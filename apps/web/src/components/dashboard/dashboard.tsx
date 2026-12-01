"use client";

import { Activity, Bot, Crosshair, Globe, Layers, Plug, Server, Siren, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { explorerHref, type Filters } from "@/lib/filters";
import { useT } from "@/lib/i18n/client";
import { BarList, EmptyState, Panel, SeverityBadge, StatCard } from "./parts";
import { TrendChart } from "./trend-chart";
import { severities, severityMeta, type Alert, type DashboardData, type Range } from "./types";

function AlertPanel({ alert, ipHref, incidentHref, onClose }: { alert: Alert; ipHref: string | null; incidentHref: string; onClose: () => void }) {
  const t = useT();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (ref.current && !ref.current.open) ref.current.showModal();
  }, []);

  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="alert-title"
      className="m-0 ml-auto h-dvh max-h-dvh w-full max-w-lg overflow-y-auto border-l bg-card p-6 text-foreground backdrop:bg-black/50 backdrop:backdrop-blur-sm">
      <div className="flex items-start justify-between gap-3">
        <div>
          <SeverityBadge severity={alert.severity} />
          <h2 id="alert-title" className="font-heading mt-3 text-2xl font-semibold">{alert.title}</h2>
          <p className="mt-1 font-mono text-xs text-muted-foreground">{alert.id.slice(0, 16)}</p>
        </div>
        <Button variant="outline" onClick={() => ref.current?.close()}>{t.common.close}</Button>
      </div>
      <dl className="mt-6 grid grid-cols-2 gap-3 text-sm">
        {[[t.dashboard.asset, alert.asset, true], [t.dashboard.sourceIp, alert.ip, true], [t.dashboard.time, alert.time, false], [t.dashboard.source, alert.source, false], [t.dashboard.mitreShort, alert.mitre, true]].map(([k, v, mono]) => (
          <div key={String(k)} className="rounded-xl border bg-background/50 p-3">
            <dt className="text-xs text-muted-foreground">{k}</dt>
            <dd className={`mt-0.5 break-all ${mono ? "font-mono" : ""}`}>{v}</dd>
          </div>
        ))}
      </dl>
      <h3 className="mt-6 text-sm font-semibold">{t.dashboard.rawEvent}</h3>
      <pre className="mt-2 rounded-xl bg-muted p-3 font-mono text-xs break-all whitespace-pre-wrap">{alert.raw}</pre>
      <div className="mt-6 flex flex-wrap gap-2">
        {ipHref && <Link href={ipHref} className="rounded-lg border px-3 py-2 text-sm hover:border-primary">{t.dashboard.traceIp}</Link>}
        <Link href={incidentHref} className="rounded-lg bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/85">{t.dashboard.makeIncident}</Link>
      </div>
    </dialog>
  );
}

export function Dashboard({ tenants, tenantId, range, data }: {
  tenants: { id: string; name: string }[]; tenantId: string; range: Range; data: DashboardData;
}) {
  const router = useRouter();
  const t = useT();
  const L = t.localeTag;
  const [table, setTable] = useState(false);
  const [selected, setSelected] = useState<Alert | null>(null);
  const go = (tenant: string, r: Range) => router.push(`/dashboard?tenant=${tenant}&range=${r}`);
  const to = (filters: Partial<Filters>) => explorerHref(tenantId, { range, ...filters });

  useEffect(() => {
    const timer = setInterval(() => {
      if (!document.hidden) router.refresh();
    }, 30_000);
    return () => clearInterval(timer);
  }, [router]);

  const { alerts, integrations, tactics, topIps, topHosts } = data;
  const down = integrations.filter((i) => !i.ok);
  const totalSpark = data.trend.map((d) => severities.reduce((n, s) => n + d[s], 0));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2 rounded-xl border bg-card px-3 py-1.5 text-sm">
          <span className="sr-only">{t.common.tenant}</span>
          <select value={tenantId} onChange={(e) => go(e.target.value, range)} className="bg-transparent font-medium focus:outline-none">
            {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
        </label>
        <div role="group" aria-label={t.common.timeRange} className="flex rounded-xl border bg-card p-1">
          {(["1h", "24h", "7d"] as Range[]).map((r) => (
            <button key={r} aria-pressed={r === range} onClick={() => go(tenantId, r)}
              className={`rounded-lg px-3 py-1 text-sm ${r === range ? "bg-primary font-medium text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>{t.ranges[r]}</button>
          ))}
        </div>
        <span className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
          <span className="relative flex size-2">
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-(--status-good) opacity-60" />
            <span className="relative inline-flex size-2 rounded-full bg-(--status-good)" />
          </span>
          {t.dashboard.live}
        </span>
      </div>

      {down.length > 0 && (
        <p role="status" className="flex items-center gap-3 rounded-2xl border border-(--sev-critical)/50 bg-(--sev-critical)/8 px-4 py-3 text-sm">
          <TriangleAlert className="size-5 shrink-0 text-(--sev-critical)" aria-hidden="true" />
          <span>{t.dashboard.sourcesDown(down.map((i) => i.name).join(", "))}</span>
        </p>
      )}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {severities.map((s) => (
          <StatCard key={s} label={severityMeta[s].label} value={data.totals[s]} color={severityMeta[s].color}
            spark={data.trend.map((d) => d[s])} href={to({ severity: s })} locale={L} />
        ))}
        <StatCard label={t.dashboard.totalEvents} value={data.total} spark={totalSpark} href={to({})} locale={L} />
        <StatCard label={t.dashboard.activeSources} value={`${integrations.length - down.length}/${integrations.length}`} icon={Plug}
          hint={down.length ? t.dashboard.silentCount(down.length) : t.dashboard.allSending} />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title={t.dashboard.trend} icon={Activity} description={t.dashboard.trendDesc} className="xl:col-span-2"
          action={<Button variant="outline" size="sm" onClick={() => setTable(!table)}>{table ? t.dashboard.chart : t.dashboard.table}</Button>}>
          <ul className="mb-3 flex flex-wrap gap-2">
            {severities.map((s) => <li key={s}><SeverityBadge severity={s} /></li>)}
          </ul>
          {table ? (
            <div className="h-[26rem] overflow-auto rounded-xl border">
              <table className="w-full text-right text-sm tabular-nums">
                <thead className="sticky top-0 bg-muted"><tr><th className="px-3 py-1.5 text-left">{t.dashboard.time}</th>{severities.map((s) => <th key={s} className="px-3">{severityMeta[s].label}</th>)}</tr></thead>
                <tbody>{data.trend.map((d) => <tr key={d.time} className="border-t"><td className="px-3 py-1 text-left">{d.time}</td>{severities.map((s) => <td key={s} className="px-3">{d[s]}</td>)}</tr>)}</tbody>
              </table>
            </div>
          ) : <TrendChart data={data.trend} className="h-[26rem]" />}
        </Panel>

        <Panel title={t.dashboard.queue} icon={Siren} description={t.dashboard.queueDesc}>
          {alerts.length === 0 ? <EmptyState text={t.dashboard.noAlerts} /> : (
            <ul className="-mx-1 max-h-[30rem] space-y-1.5 overflow-y-auto px-1">
              {alerts.map((a) => (
                <li key={a.id}>
                  <button onClick={() => setSelected(a)} style={{ borderLeftColor: severityMeta[a.severity].color }}
                    className="w-full rounded-xl border border-l-4 bg-background/40 px-3 py-2 text-left transition hover:bg-muted">
                    <span className="flex items-center justify-between gap-2">
                      <SeverityBadge severity={a.severity} />
                      <span className="text-[11px] text-muted-foreground">{a.time}</span>
                    </span>
                    <span className="mt-1 block truncate text-sm font-medium">{a.title}</span>
                    <span className="block truncate font-mono text-[11px] text-muted-foreground">{a.asset} · {a.ip} · {a.source}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
        <Panel title={t.dashboard.topIp} icon={Globe} description={t.dashboard.clickToTrace}><BarList items={topIps} href={(ip) => to({ ip })} empty={t.common.noData} locale={L} /></Panel>
        <Panel title={t.dashboard.topHost} icon={Server}><BarList items={topHosts} href={(host) => to({ host })} empty={t.common.noData} locale={L} /></Panel>
        <Panel title={t.dashboard.mitre} icon={Crosshair} description={t.dashboard.mitreDesc}>
          <BarList items={tactics} href={(tactic) => to({ tactic })} color="var(--primary)" empty={t.common.noData} locale={L} />
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title={t.dashboard.health} icon={Layers} className="xl:col-span-2"
          action={<Link href={`/integrations?tenant=${tenantId}`} className="text-sm text-link hover:underline">{t.common.manage}</Link>}>
          {integrations.length === 0 ? <EmptyState text={t.dashboard.noIntegrations} /> : (
            <ul className="grid gap-3 sm:grid-cols-2">
              {integrations.map((i) => (
                <li key={i.name} className="flex items-center justify-between gap-3 rounded-xl border bg-background/40 px-4 py-3">
                  <span className="min-w-0">
                    <span className="block truncate text-sm font-medium">{i.name}</span>
                    <span className="text-xs text-muted-foreground">{t.dashboard.lastData(i.last)}</span>
                  </span>
                  <span className={`flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ${i.ok ? "bg-(--status-good)/12" : "bg-(--sev-critical)/12"}`}>
                    <span aria-hidden="true" className="size-1.5 rounded-full" style={{ background: i.ok ? "var(--status-good)" : "var(--sev-critical)" }} />
                    {i.ok ? t.dashboard.active : t.dashboard.silent}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title={t.dashboard.ai} icon={Bot}>
          <div className="relative overflow-hidden rounded-xl border border-dashed p-5">
            <div aria-hidden="true" className="pointer-events-none absolute -top-10 -right-10 size-32 rounded-full bg-primary/15 blur-2xl" />
            <p className="relative text-sm">{t.dashboard.aiText}</p>
            <Link href="/ai" className="relative mt-3 inline-block text-sm text-link hover:underline">{t.dashboard.aiLink}</Link>
          </div>
        </Panel>
      </div>

      {selected && (
        <AlertPanel key={selected.id} alert={selected} onClose={() => setSelected(null)}
          ipHref={selected.ip !== "-" ? to({ ip: selected.ip }) : null}
          incidentHref={`/incidents/new?tenant=${tenantId}&event=${selected.id}`} />
      )}
    </div>
  );
}
