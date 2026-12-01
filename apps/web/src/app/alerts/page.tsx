import { BellRing, CircleCheck, Eye, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AlertActions, AutoRefresh } from "@/components/alert-controls";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, SeverityBadge, StatCard } from "@/components/dashboard/parts";
import { severityMeta } from "@/components/dashboard/types";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { explorerHref } from "@/lib/filters";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { listAlerts, listDetections } from "@/lib/server/detection";

export const metadata: Metadata = { title: "Alerts · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const FILTERS = ["active", "open", "acknowledged", "closed", "all"] as const;
const IP = /^[0-9a-f:.]+$/i;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const al = t.alerts;
  const L = t.localeTag;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  const status = (FILTERS as readonly string[]).includes(params.status as string) ? (params.status as string) : "active";
  await auditView(session.userId, tenant.id, "alerts.view");

  const [data, det] = await Promise.all([listAlerts(tenant.id, status), listDetections(tenant.id)]);
  const c = data.counts;
  const sum = (st: string, sev?: string) => Object.entries(c).filter(([k]) => k.startsWith(st + ":") && (!sev || k.endsWith(":" + sev))).reduce((n, [, v]) => n + v, 0);
  const activeRules = det.rules.filter((r) => r.enabled).length;
  const time = new Intl.DateTimeFormat(L, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });

  return (
    <>
      <AutoRefresh />
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <nav aria-label={al.status} className="flex rounded-xl border bg-card p-1">
          {FILTERS.map((f) => (
            <Link key={f} href={`/alerts?tenant=${tenant.id}&status=${f}`} aria-current={f === status ? "true" : undefined}
              className={`rounded-lg px-3 py-1 text-sm ${f === status ? "bg-primary font-medium text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>
              {al.filters[f]}
            </Link>
          ))}
        </nav>
        <span className="ml-auto text-xs text-muted-foreground">{al.autoRefresh}</span>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard locale={L} label={al.kpiOpen} value={sum("open")} icon={BellRing} color={sum("open") ? "var(--sev-high)" : undefined} />
        <StatCard locale={L} label={al.kpiCritical} value={sum("open", "critical") + sum("acknowledged", "critical")} icon={ShieldAlert} color={severityMeta.critical.color} />
        <StatCard locale={L} label={al.kpiAck} value={sum("acknowledged")} icon={Eye} />
        <StatCard locale={L} label={al.kpiClosed} value={sum("closed")} icon={CircleCheck} />
      </div>

      {activeRules === 0 && (
        <p className="rounded-xl border border-dashed bg-card px-4 py-3 text-sm">
          {al.noRules} <Link href={`/detections?tenant=${tenant.id}`} className="font-medium text-primary hover:underline">{al.setup}</Link>
        </p>
      )}
      {!data.can_write && <p className="text-sm text-muted-foreground">{al.readOnly}</p>}

      {data.alerts.length === 0 ? <EmptyState text={al.empty} /> : (
        <ul className="space-y-2">
          {data.alerts.map((a) => (
            <li key={a.id} style={{ borderLeftColor: severityMeta[a.severity].color }}
              className={`flex flex-wrap items-start gap-x-4 gap-y-2 rounded-xl border border-l-4 bg-card px-4 py-3 ${a.status === "closed" ? "opacity-60" : ""}`}>
              <div className="min-w-64 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={a.severity} />
                  <span className="rounded-md border px-1.5 py-0.5 text-[11px]">{al.statuses[a.status]}</span>
                  <span className="text-xs text-muted-foreground">{a.rule_name}</span>
                </div>
                <p className="font-medium">{a.title}</p>
                <p className="text-xs text-muted-foreground">
                  {al.events}: <strong className="text-foreground tabular-nums">{a.event_count.toLocaleString(L)}</strong> · {al.firstSeen} {time.format(new Date(a.first_seen))} · {al.lastSeen} {time.format(new Date(a.last_seen))}
                  {a.handled_by && ` · ${al.handledBy(a.handled_by)}`}
                  {a.group_value && IP.test(a.group_value) && a.group_value.includes(".") && (
                    <> · <Link href={explorerHref(tenant.id, { range: "24h", ip: a.group_value })} className="text-primary hover:underline">{al.viewLogs}</Link></>
                  )}
                </p>
              </div>
              {data.can_write && (
                <AlertActions tenantId={tenant.id} id={a.id} status={a.status} incidentId={a.incident_id}
                  incidentLabel={a.incident_number ? t.incidents.number(a.incident_number) : null} />
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export default function AlertsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="alerts"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
