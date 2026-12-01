import { Activity, Crosshair, Globe, Layers, Server, Tag, Target } from "lucide-react";
import type { Metadata } from "next";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { BarList, EmptyState, Panel, RangeTabs, StatCard } from "@/components/dashboard/parts";
import { TrendChart } from "@/components/dashboard/trend-chart";
import { ranges, severities, severityMeta, type Range } from "@/components/dashboard/types";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { explorerHref, type Filters } from "@/lib/filters";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { analyticsData } from "@/lib/server/search";

export const metadata: Metadata = { title: "Security Analytics · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const L = t.localeTag;
  const a = t.analytics;
  const none = t.common.noData;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  const range: Range = typeof params.range === "string" && Object.hasOwn(ranges, params.range) ? (params.range as Range) : "7d";
  await auditView(session.userId, tenant.id, "analytics.view");

  const data = await analyticsData(tenant.id, range, t).catch((error) => {
    unstable_rethrow(error);
    console.error("analytics:", error instanceof Error ? error.message : "unknown");
    return null;
  });
  const to = (f: Partial<Filters>) => explorerHref(tenant.id, { range, ...f });

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <RangeTabs label={t.common.timeRange} options={{ "1h": t.ranges["1h"], "24h": t.ranges["24h"], "7d": t.ranges["7d"] }} value={range} href={(r) => `/analytics?tenant=${tenant.id}&range=${r}`} />
      </div>
      {!data ? <p role="alert" className="rounded-2xl border border-(--sev-critical) bg-card p-4">{t.common.readError}</p> : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <StatCard locale={L} label={t.dashboard.totalEvents} value={data.total} spark={data.trend.map((d) => severities.reduce((n, s) => n + d[s], 0))} href={to({})} />
            {severities.map((s) => (
              <StatCard key={s} label={severityMeta[s].label} value={data.totals[s]} color={severityMeta[s].color}
                locale={L} hint={data.total ? a.ofTotal(((data.totals[s] / data.total) * 100).toLocaleString(L, { maximumFractionDigits: 1 })) : undefined} href={to({ severity: s })} />
            ))}
          </div>
          <Panel title={a.volume} icon={Activity} description={t.dashboard.trendDesc}><TrendChart data={data.trend} /></Panel>
          <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
            <Panel title={a.bySource} icon={Layers}><BarList empty={none} locale={L} items={data.sources} href={(source) => to({ source })} /></Panel>
            <Panel title={a.byCategory} icon={Tag}><BarList empty={none} locale={L} items={data.categories} href={(category) => to({ category })} /></Panel>
            <Panel title={a.hosts} icon={Server}><BarList empty={none} locale={L} items={data.hosts} href={(host) => to({ host })} /></Panel>
            <Panel title={a.ips} icon={Globe}><BarList empty={none} locale={L} items={data.ips} href={(ip) => to({ ip })} /></Panel>
            <Panel title={a.tactics} icon={Crosshair}><BarList empty={none} locale={L} items={data.tactics} href={(tactic) => to({ tactic })} color="var(--primary)" /></Panel>
            <Panel title={a.techniques} icon={Target}><BarList empty={none} locale={L} items={data.techniques} color="var(--primary)" /></Panel>
          </div>
        </>
      )}
    </>
  );
}

export default function AnalyticsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="analytics">
        <Content searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
