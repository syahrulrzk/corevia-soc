import { Activity, Braces, ClipboardList, Crosshair, FileSpreadsheet, Globe, Layers, Plug, Server, Siren, Tag, Target } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { BarList, EmptyState, Panel, RangeTabs, SeverityBadge, StatCard } from "@/components/dashboard/parts";
import { TrendChart } from "@/components/dashboard/trend-chart";
import { severities, severityMeta } from "@/components/dashboard/types";
import { PrintButton } from "@/components/print-button";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { buildReport, isPeriod } from "@/lib/server/reports";

export const metadata: Metadata = { title: "Reports · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const zone = "Asia/Jakarta";
const linkBtn = "inline-flex items-center gap-1.5 rounded-lg border bg-card px-3 py-1.5 text-sm hover:bg-muted";

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const L = t.localeTag;
  const rp = t.reports;
  const none = t.common.noData;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  const period = isPeriod(params.period) ? params.period : "weekly";
  await auditView(session.userId, tenant.id, "report.view");

  const r = await buildReport(session.userId, session.username, tenant, period, t);
  const day = new Intl.DateTimeFormat(L, { timeZone: zone, day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const tick = new Intl.DateTimeFormat(L, period === "daily" ? { timeZone: zone, hour: "2-digit", minute: "2-digit" } : { timeZone: zone, day: "2-digit", month: "short" });
  const date = new Intl.DateTimeFormat(L, { timeZone: zone, day: "2-digit", month: "short", year: "numeric" });
  const q = `tenant=${tenant.id}&period=${period}`;
  const ev = r.events;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 print:hidden">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <RangeTabs label={rp.period} options={rp.periods} value={period} href={(p) => `/reports?tenant=${tenant.id}&period=${p}`} />
        <div role="group" aria-label={rp.exportLabel} className="ml-auto flex flex-wrap gap-2">
          <a href={`/reports/export?${q}&format=csv`} className={linkBtn}><FileSpreadsheet className="size-4" aria-hidden="true" />{rp.exportCsv}</a>
          <a href={`/reports/export?${q}&format=json`} className={linkBtn}><Braces className="size-4" aria-hidden="true" />{rp.exportJson}</a>
          <PrintButton label={rp.print} className={linkBtn} />
        </div>
      </div>

      <section className="rounded-2xl border bg-card p-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-heading text-xl font-semibold">{tenant.name} · {rp.periods[period]}</h2>
          <span className="text-sm text-muted-foreground">{rp.range(day.format(new Date(r.start)), day.format(new Date(r.end)))}</span>
        </div>
        <p className="mt-1 text-xs text-muted-foreground">{rp.generated(day.format(new Date(r.generated_at)), r.generated_by)}</p>
        <h3 className="mt-5 flex items-center gap-2 text-sm font-semibold tracking-wide text-muted-foreground uppercase">
          <ClipboardList className="size-4" aria-hidden="true" />{rp.summary}
        </h3>
        <ul className="mt-2 list-disc space-y-1.5 pl-5 leading-relaxed">
          {r.summary.map((line) => <li key={line}>{line}</li>)}
        </ul>
      </section>

      {!ev ? <p role="alert" className="rounded-2xl border border-(--sev-critical) bg-card p-4">{t.common.readError}</p> : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <StatCard locale={L} label={rp.events} value={ev.total}
              hint={ev.change_pct === null ? rp.noPrevious : rp.vsPrevious(ev.change_pct.toLocaleString(L, { signDisplay: "always" }))} />
            {severities.map((s) => (
              <StatCard key={s} locale={L} label={severityMeta[s].label} value={ev.totals[s]} color={severityMeta[s].color}
                hint={rp.vsPrevious(ev.previous.totals[s] ? ((ev.totals[s] - ev.previous.totals[s]) / ev.previous.totals[s] * 100).toLocaleString(L, { maximumFractionDigits: 1, signDisplay: "always" }) : "–")} />
            ))}
          </div>
          <Panel title={rp.volume} icon={Activity} description={t.dashboard.trendDesc} className="break-inside-avoid">
            <TrendChart data={ev.trend.map(({ ts, ...c }) => ({ time: tick.format(new Date(ts)), ...c }))} />
          </Panel>
          <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3 print:grid-cols-2">
            {([["ips", Globe], ["hosts", Server], ["sources", Layers], ["categories", Tag], ["tactics", Crosshair], ["techniques", Target]] as const).map(([k, icon]) => (
              <Panel key={k} title={rp.top[k]} icon={icon} className="break-inside-avoid">
                <BarList empty={none} locale={L} items={ev.top[k].slice(0, 8)} color={k === "tactics" || k === "techniques" ? "var(--primary)" : undefined} />
              </Panel>
            ))}
          </div>
        </>
      )}

      <div className="grid gap-5 xl:grid-cols-2 print:grid-cols-1">
        <Panel title={rp.incidents} icon={Siren} className="break-inside-avoid">
          {!r.incidents ? <p role="alert" className="text-sm">{rp.incidentsError}</p> : (
            <>
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {([[rp.opened, r.incidents.opened], [rp.resolved, r.incidents.resolved], [rp.activeNow, r.incidents.active], [rp.unassigned, r.incidents.unassigned]] as const).map(([k, v]) => (
                  <div key={k} className="rounded-xl border p-3">
                    <dt className="text-xs text-muted-foreground">{k}</dt>
                    <dd className="text-2xl font-semibold tabular-nums">{v.toLocaleString(L)}</dd>
                  </div>
                ))}
              </dl>
              <h3 className="mt-5 mb-2 text-sm font-medium">{rp.openedList}</h3>
              {r.incidents.list.length === 0 ? <EmptyState text={rp.noIncidents} /> : (
                <ul className="divide-y text-sm">
                  {r.incidents.list.map((i) => (
                    <li key={i.id} className="flex flex-wrap items-center gap-3 py-2">
                      <Link href={`/incidents/${i.id}?tenant=${tenant.id}`} className="font-mono text-xs text-muted-foreground hover:underline">{t.incidents.number(i.number)}</Link>
                      <SeverityBadge severity={i.severity} />
                      <span className="min-w-40 flex-1 truncate">{i.title}</span>
                      <span className="text-xs text-muted-foreground">{t.incidents.statuses[i.status]} · {date.format(new Date(i.created_at))}</span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </Panel>

        <Panel title={rp.ingestion} icon={Plug} className="break-inside-avoid">
          {r.ingestion.length === 0 ? <EmptyState text={rp.noSources} /> : (
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-muted-foreground">
                <tr><th className="py-2 font-medium">{rp.integration}</th><th className="py-2 text-right font-medium">{rp.eventsCol}</th><th className="py-2 pl-4 font-medium">{rp.status}</th></tr>
              </thead>
              <tbody className="divide-y">
                {r.ingestion.map((i) => (
                  <tr key={i.id}>
                    <td className="py-2">{i.name} <span className="text-xs text-muted-foreground">({i.type})</span></td>
                    <td className="py-2 text-right tabular-nums">{i.events.toLocaleString(L)}</td>
                    <td className="py-2 pl-4">
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="size-2 rounded-full" style={{ background: i.ok === null ? "var(--muted-foreground)" : i.ok ? "var(--sev-low)" : "var(--sev-critical)" }} />
                        {i.ok === null ? rp.unknown : i.ok ? rp.ok : rp.silent}
                        {i.last && <span className="text-xs text-muted-foreground">· {i.last}</span>}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>
      <p className="text-xs text-muted-foreground">{rp.note}</p>
    </>
  );
}

export default function ReportsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="reports"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
