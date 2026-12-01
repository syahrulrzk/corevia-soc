import "server-only";
import type { Dict } from "@/lib/i18n/dictionaries";
import { severities, type Alert, type DashboardData, type Range, type Severity } from "@/components/dashboard/types";

// Sementara web membaca OpenSearch langsung; dipindah ke core-api saat sudah ada.
const windows: Record<Range, { ms: number; step: string }> = {
  "1h": { ms: 3_600_000, step: "5m" },
  "24h": { ms: 86_400_000, step: "1h" },
  "7d": { ms: 604_800_000, step: "1d" },
};
const zone = "Asia/Jakarta";
const fmt = (tag: string, options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(tag, { timeZone: zone, ...options });

type Bucket = { key: string | number; doc_count: number; sev?: { buckets: Bucket[] }; last?: { value: number | null } };
type Hit = { _source: Record<string, string> & { mitre_id?: string[] } };
type Response = { hits: { total: { value: number }; hits: Hit[] }; aggregations?: Record<string, { buckets: Bucket[] }> };

/** tenantId WAJIB berasal dari query yang sudah difilter RLS, bukan dari input user. */
async function search(tenantId: string, body: { query?: object; [k: string]: unknown }): Promise<Response> {
  if (!/^[0-9a-f-]{36}$/.test(tenantId)) throw new Error("tenant id tidak valid");
  const base = process.env.OPENSEARCH_URL ?? "http://127.0.0.1:19200";
  const filter = [{ term: { tenant_id: tenantId } }, ...(body.query ? [body.query] : [])];
  const res = await fetch(`${base}/events-${tenantId}-*/_search?ignore_unavailable=true&allow_no_indices=true`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ track_total_hits: true, ...body, query: { bool: { filter } } }),
    cache: "no-store",
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`pencarian gagal (${res.status})`);
  return res.json();
}

const ago = (ms: number, t: Dict) => {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return t.time.secondsAgo(s);
  if (s < 3600) return t.time.minutesAgo(Math.floor(s / 60));
  return t.time.hoursAgo(Math.floor(s / 3600));
};

export async function dashboardData(tenantId: string, range: Range, integrationNames: { id: string; name: string }[], t: Dict): Promise<DashboardData> {
  const now = Date.now();
  const { ms, step } = windows[range];
  const time = { range: { event_time: { gte: now - ms, lte: now } } };
  const terms = (field: string) => ({ terms: { field, size: 6 } });

  const [stats, urgent, seen] = await Promise.all([
    search(tenantId, {
      size: 0, query: time,
      aggs: {
        trend: {
          date_histogram: { field: "event_time", fixed_interval: step, time_zone: zone, min_doc_count: 0, extended_bounds: { min: now - ms, max: now } },
          aggs: { sev: { terms: { field: "severity" } } },
        },
        sev: { terms: { field: "severity" } },
        ips: terms("source_ip"), hosts: terms("hostname"), tactics: terms("mitre_tactic"),
      },
    }),
    Promise.all((["critical", "high"] as const).map((severity) =>
      search(tenantId, { size: 5, sort: [{ event_time: "desc" }], query: { bool: { filter: [time, { term: { severity } }] } } }))),
    search(tenantId, { size: 0, aggs: { src: { terms: { field: "integration_id", size: 100 }, aggs: { last: { max: { field: "ingestion_time" } } } } } }),
  ]);

  const buckets = (name: string) => stats.aggregations?.[name]?.buckets ?? [];
  const counts = (list: Bucket[]) =>
    Object.fromEntries(severities.map((s) => [s, list.find((b) => b.key === s)?.doc_count ?? 0])) as Record<Severity, number>;
  const top = (name: string) => buckets(name).map((b) => ({ label: String(b.key), value: b.doc_count }));
  const label = range === "7d" ? fmt(t.localeTag, { day: "2-digit", month: "short" }) : fmt(t.localeTag, { hour: "2-digit", minute: "2-digit" });
  const full = fmt(t.localeTag, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });

  const alerts: Alert[] = urgent.flatMap((r) => r.hits.hits).slice(0, 7).map(({ _source: e }) => ({
    id: e.event_id, severity: e.severity as Severity, title: e.message || t.time.noMessage,
    asset: e.hostname || "-", ip: e.source_ip || "-", source: e.source_name,
    time: full.format(new Date(e.event_time)), mitre: e.mitre_id?.join(", ") || "-", raw: e.raw_event,
  }));

  const lastSeen = new Map((seen.aggregations?.src.buckets ?? []).map((b) => [String(b.key), b.last?.value ?? 0]));

  return {
    trend: buckets("trend").map((b) => ({ time: label.format(new Date(Number(b.key))), ...counts(b.sev?.buckets ?? []) })),
    totals: counts(buckets("sev")),
    total: stats.hits.total.value,
    alerts,
    topIps: top("ips"), topHosts: top("hosts"), tactics: top("tactics"),
    integrations: integrationNames.map((i) => {
      const last = lastSeen.get(i.id);
      return { name: i.name, ok: !!last && now - last < 15 * 60_000, last: last ? ago(last, t) : t.time.never };
    }),
  };
}

export type LogEvent = {
  event_id: string; event_time: string; ingestion_time: string; severity: Severity; source_name: string;
  hostname?: string; source_ip?: string; message?: string; raw_event: string; [k: string]: unknown;
};

export type Health = { id: string; name: string; ok: boolean; last: string };

export async function integrationHealth(tenantId: string, list: { id: string; name: string }[], t: Dict): Promise<Health[]> {
  const r = await search(tenantId, { size: 0, aggs: { src: { terms: { field: "integration_id", size: 100 }, aggs: { last: { max: { field: "ingestion_time" } } } } } });
  const seen = new Map((r.aggregations?.src.buckets ?? []).map((b) => [String(b.key), b.last?.value ?? 0]));
  const now = Date.now();
  return list.map((i) => {
    const last = seen.get(i.id) ?? 0;
    return { id: i.id, name: i.name, ok: !!last && now - last < 15 * 60_000, last: last ? ago(last, t) : t.time.never };
  });
}

export async function tenantSummary(tenantId: string) {
  const r = await search(tenantId, { size: 0, query: { range: { event_time: { gte: Date.now() - 86_400_000 } } }, aggs: { sev: { terms: { field: "severity" } } } });
  const sev = r.aggregations?.sev.buckets ?? [];
  const count = (k: Severity) => sev.find((b) => b.key === k)?.doc_count ?? 0;
  return { total: r.hits.total.value, critical: count("critical"), high: count("high") };
}

/** Waktu event tertua yang masih tersimpan (null jika kosong). */
export async function oldestEvent(tenantId: string) {
  const r = await search(tenantId, { size: 0, track_total_hits: false, aggs: { min: { min: { field: "event_time" } } } } as never);
  const v = (r.aggregations as unknown as { min?: { value: number | null } } | undefined)?.min?.value;
  return typeof v === "number" ? new Date(v) : null;
}

export async function analyticsData(tenantId: string, range: Range, t: Dict) {
  const now = Date.now();
  const { ms, step } = windows[range];
  const terms = (field: string, size = 8) => ({ terms: { field, size } });
  const r = await search(tenantId, {
    size: 0, query: { range: { event_time: { gte: now - ms, lte: now } } },
    aggs: {
      trend: {
        date_histogram: { field: "event_time", fixed_interval: step, time_zone: zone, min_doc_count: 0, extended_bounds: { min: now - ms, max: now } },
        aggs: { sev: { terms: { field: "severity" } } },
      },
      sev: { terms: { field: "severity" } },
      sources: terms("source_name"), categories: terms("event_category"), hosts: terms("hostname"),
      ips: terms("source_ip"), tactics: terms("mitre_tactic"), techniques: terms("mitre_id"),
    },
  });
  const buckets = (name: string) => r.aggregations?.[name]?.buckets ?? [];
  const counts = (list: Bucket[]) =>
    Object.fromEntries(severities.map((s) => [s, list.find((b) => b.key === s)?.doc_count ?? 0])) as Record<Severity, number>;
  const top = (name: string) => buckets(name).map((b) => ({ label: String(b.key), value: b.doc_count }));
  const label = range === "7d" ? fmt(t.localeTag, { day: "2-digit", month: "short" }) : fmt(t.localeTag, { hour: "2-digit", minute: "2-digit" });
  return {
    total: r.hits.total.value,
    totals: counts(buckets("sev")),
    trend: buckets("trend").map((b) => ({ time: label.format(new Date(Number(b.key))), ...counts(b.sev?.buckets ?? []) })),
    sources: top("sources"), categories: top("categories"), hosts: top("hosts"),
    ips: top("ips"), tactics: top("tactics"), techniques: top("techniques"),
  };
}

/** Ambil event berdasarkan id, hanya dari index tenant ini. */
export async function getEvents(tenantId: string, ids: string[]): Promise<LogEvent[]> {
  const valid = ids.filter((id) => /^[0-9a-f]{64}$/.test(id)).slice(0, 100);
  if (valid.length === 0) return [];
  const res = await search(tenantId, { size: valid.length, sort: [{ event_time: "desc" }], query: { terms: { event_id: valid } } });
  return res.hits.hits.map((h) => h._source as unknown as LogEvent);
}

export const reportPeriods = {
  daily: { ms: 86_400_000, step: "1h" },
  weekly: { ms: 7 * 86_400_000, step: "1d" },
  monthly: { ms: 30 * 86_400_000, step: "1d" },
} as const;
export type Period = keyof typeof reportPeriods;

/** Agregat event untuk laporan: periode [end - ms, end) dan periode sebelumnya sebagai pembanding. */
export async function reportEvents(tenantId: string, period: Period, end: number) {
  const { ms, step } = reportPeriods[period];
  const start = end - ms;
  const terms = (field: string, size = 10) => ({ terms: { field, size } });
  const [cur, prev] = await Promise.all([
    search(tenantId, {
      size: 0, query: { range: { event_time: { gte: start, lt: end } } },
      aggs: {
        trend: {
          date_histogram: { field: "event_time", fixed_interval: step, time_zone: zone, min_doc_count: 0, extended_bounds: { min: start, max: end - 1 } },
          aggs: { sev: { terms: { field: "severity" } } },
        },
        sev: { terms: { field: "severity" } },
        sources: terms("source_name"), categories: terms("event_category"), hosts: terms("hostname"),
        ips: terms("source_ip"), tactics: terms("mitre_tactic"), techniques: terms("mitre_id"),
        integrations: terms("integration_id", 100),
      },
    }),
    search(tenantId, { size: 0, query: { range: { event_time: { gte: start - ms, lt: start } } }, aggs: { sev: { terms: { field: "severity" } } } }),
  ]);
  const counts = (list: Bucket[]) =>
    Object.fromEntries(severities.map((s) => [s, list.find((b) => b.key === s)?.doc_count ?? 0])) as Record<Severity, number>;
  const buckets = (name: string) => cur.aggregations?.[name]?.buckets ?? [];
  const top = (name: string) => buckets(name).map((b) => ({ label: String(b.key), value: b.doc_count }));
  return {
    start, end,
    total: cur.hits.total.value,
    totals: counts(buckets("sev")),
    previous: { total: prev.hits.total.value, totals: counts(prev.aggregations?.sev.buckets ?? []) },
    trend: buckets("trend").map((b) => ({ ts: Number(b.key), ...counts(b.sev?.buckets ?? []) })),
    sources: top("sources"), categories: top("categories"), hosts: top("hosts"),
    ips: top("ips"), tactics: top("tactics"), techniques: top("techniques"),
    perIntegration: Object.fromEntries(buckets("integrations").map((b) => [String(b.key), b.doc_count])) as Record<string, number>,
  };
}
