import "server-only";
import { unstable_rethrow } from "next/navigation";
import { severities, type Severity } from "@/components/dashboard/types";
import type { Dict } from "@/lib/i18n/dictionaries";
import { activeStatuses, type Status } from "@/lib/incidents";
import { withContext } from "./db";
import { listIncidents } from "./incidents";
import { integrationHealth, reportEvents, reportPeriods, type Period } from "./search";

export const periods = Object.keys(reportPeriods) as Period[];
export const isPeriod = (v: unknown): v is Period => typeof v === "string" && Object.hasOwn(reportPeriods, v);

type TopItem = { label: string; value: number };
type EventsReport = {
  total: number;
  totals: Record<Severity, number>;
  previous: { total: number; totals: Record<Severity, number> };
  change_pct: number | null;
  trend: ({ ts: number } & Record<Severity, number>)[];
  top: {
    sources: TopItem[];
    categories: TopItem[];
    hosts: TopItem[];
    ips: TopItem[];
    tactics: TopItem[];
    techniques: TopItem[];
  };
};

type IngestionItem = { id: string; name: string; type: string; events: number; ok: boolean | null; last: string | null };

type IncidentItem = {
  id: string;
  number: number;
  title: string;
  severity: Severity;
  status: Status;
  assignee: string | null;
  created_at: string;
};
type IncidentsReport = {
  opened: number;
  resolved: number;
  active: number;
  activeCritical: number;
  unassigned: number;
  openedBySeverity: Record<Severity, number>;
  list: IncidentItem[];
};

export type ReportBase = {
  tenant: { id: string; name: string; slug: string };
  period: Period;
  start: string;
  end: string;
  generated_at: string;
  generated_by: string;
  events: EventsReport | null;
  ingestion: IngestionItem[];
  incidents: IncidentsReport | null;
};
export type Report = ReportBase & { summary: string[] };

const pct = (cur: number, prev: number) => (prev === 0 ? null : Math.round(((cur - prev) / prev) * 1000) / 10);

/**
 * Laporan satu tenant. tenant WAJIB berasal dari requireTenant (daftar yang sudah difilter akses),
 * bukan dari input mentah. Event null jika OpenSearch tidak bisa dibaca (laporan tetap tampil).
 */
export async function buildReport(userId: string, username: string, tenant: { id: string; name: string; slug: string }, period: Period, t: Dict): Promise<Report> {
  const end = Date.now();
  const start = end - reportPeriods[period].ms;
  const list = await withContext({ userId, tenantId: tenant.id }, async (db) =>
    (await db.query<{ id: string; name: string; source_type: string }>(
      "SELECT id, name, source_type FROM integrations WHERE tenant_id = $1 AND enabled ORDER BY name", [tenant.id])).rows);

  const soft = <T,>(label: string) => (error: unknown): T | null => {
    unstable_rethrow(error);
    console.error(`report ${label}:`, error instanceof Error ? error.message : "unknown");
    return null;
  };
  const [events, health, incidents] = await Promise.all([
    reportEvents(tenant.id, period, end).catch(soft<Awaited<ReturnType<typeof reportEvents>>>("events")),
    integrationHealth(tenant.id, list, t).catch(soft<Awaited<ReturnType<typeof integrationHealth>>>("health")),
    listIncidents(tenant.id).then((r) => r.rows).catch(soft<Awaited<ReturnType<typeof listIncidents>>["rows"]>("incidents")),
  ]);

  const opened = (incidents ?? []).filter((i) => i.created_at.getTime() >= start);
  const done = (s: Status) => s === "resolved" || s === "closed";
  const inc = incidents && {
    opened: opened.length,
    // Perkiraan: status selesai dan terakhir diubah dalam periode ini.
    resolved: incidents.filter((i) => done(i.status) && i.updated_at.getTime() >= start).length,
    active: incidents.filter((i) => activeStatuses.includes(i.status)).length,
    activeCritical: incidents.filter((i) => activeStatuses.includes(i.status) && i.severity === "critical").length,
    unassigned: incidents.filter((i) => activeStatuses.includes(i.status) && !i.assignee_id).length,
    openedBySeverity: Object.fromEntries(severities.map((s) => [s, opened.filter((i) => i.severity === s).length])) as Record<Severity, number>,
    list: opened.slice(0, 50).map((i) => ({
      id: i.id, number: i.number, title: i.title, severity: i.severity, status: i.status,
      assignee: i.assignee, created_at: i.created_at.toISOString(),
    })),
  };

  const ingestion = list.map((i) => {
    const h = health?.find((x) => x.id === i.id);
    return { id: i.id, name: i.name, type: i.source_type, events: events?.perIntegration[i.id] ?? 0, ok: h?.ok ?? null, last: h?.last ?? null };
  });

  const report: ReportBase = {
    tenant: { id: tenant.id, name: tenant.name, slug: tenant.slug },
    period, start: new Date(start).toISOString(), end: new Date(end).toISOString(),
    generated_at: new Date(end).toISOString(), generated_by: username,
    events: events ? {
      total: events.total,
      totals: events.totals,
      previous: events.previous, change_pct: pct(events.total, events.previous.total),
      trend: events.trend,
      top: { sources: events.sources, categories: events.categories, hosts: events.hosts, ips: events.ips, tactics: events.tactics, techniques: events.techniques },
    } : null,
    ingestion,
    incidents: inc,
  };
  return { ...report, summary: summarize(report, t) };
}

/** Ringkasan eksekutif berbasis aturan: hanya menyatakan fakta dari angka di laporan. */
function summarize(r: ReportBase, t: Dict): string[] {
  const s = t.reports.lines;
  const L = t.localeTag;
  const n = (v: number) => v.toLocaleString(L);
  const out: string[] = [];
  if (!r.events) out.push(s.noEvents);
  else {
    out.push(s.total(n(r.events.total), r.events.change_pct === null ? null : r.events.change_pct.toLocaleString(L, { signDisplay: "always" })));
    const urgent = r.events.totals.critical + r.events.totals.high;
    out.push(urgent ? s.urgent(n(r.events.totals.critical), n(r.events.totals.high)) : s.noUrgent);
    const ip = r.events.top.ips[0], host = r.events.top.hosts[0], tactic = r.events.top.tactics[0];
    if (ip) out.push(s.topIp(ip.label, n(ip.value)));
    if (host) out.push(s.topHost(host.label, n(host.value)));
    if (tactic) out.push(s.topTactic(tactic.label, n(tactic.value)));
  }
  if (r.incidents) out.push(s.incidents(n(r.incidents.opened), n(r.incidents.resolved), n(r.incidents.active), n(r.incidents.unassigned)));
  const silent = r.ingestion.filter((i) => i.ok === false).map((i) => i.name);
  if (r.ingestion.length === 0) out.push(s.noSources);
  else if (silent.length) out.push(s.silent(silent.join(", ")));
  else if (r.ingestion.every((i) => i.ok)) out.push(s.allOk(n(r.ingestion.length)));
  return out;
}

/** CSV aman untuk spreadsheet: sel yang diawali = + - @ diberi prefiks ' (data log tidak tepercaya). */
export function toCsv(r: Report) {
  const cell = (v: unknown) => {
    let s = v === null || v === undefined ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows: unknown[][] = [["section", "key", "value", "detail"]];
  rows.push(["meta", "tenant", r.tenant.name, r.tenant.slug], ["meta", "period", r.period, `${r.start} / ${r.end}`],
    ["meta", "generated", r.generated_at, r.generated_by]);
  r.summary.forEach((line, i) => rows.push(["summary", i + 1, line, ""]));
  if (r.events) {
    rows.push(["events", "total", r.events.total, `previous=${r.events.previous.total}`]);
    for (const s of severities) rows.push(["events", s, r.events.totals[s], `previous=${r.events.previous.totals[s]}`]);
    for (const p of r.events.trend) rows.push(["trend", new Date(p.ts).toISOString(), severities.reduce((n, s) => n + p[s], 0), severities.map((s) => `${s}=${p[s]}`).join(" ")]);
    for (const [k, items] of Object.entries(r.events.top) as [string, TopItem[]][]) for (const it of items) rows.push([`top_${k}`, it.label, it.value, ""]);
  }
  for (const i of r.ingestion) rows.push(["ingestion", i.name, i.events, `${i.type}; ${i.ok === null ? "unknown" : i.ok ? "ok" : "silent"}`]);
  if (r.incidents) {
    rows.push(["incidents", "opened", r.incidents.opened, ""], ["incidents", "resolved", r.incidents.resolved, ""],
      ["incidents", "active", r.incidents.active, ""], ["incidents", "unassigned", r.incidents.unassigned, ""]);
    for (const i of r.incidents.list) rows.push(["incident", `INC-${String(i.number).padStart(4, "0")}`, i.title, `${i.severity}; ${i.status}; ${i.assignee ?? "-"}; ${i.created_at}`]);
  }
  return "﻿" + rows.map((row) => row.map(cell).join(",")).join("\r\n") + "\r\n";
}
