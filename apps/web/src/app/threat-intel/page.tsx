import { Crosshair, ListChecks, Radar, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, RangeTabs, SeverityBadge, StatCard } from "@/components/dashboard/parts";
import { AddIOCs, IOCDelete, IOCToggle } from "@/components/ioc-controls";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { explorerHref } from "@/lib/filters";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { listIOCs, matchIOCs, type IOC } from "@/lib/server/threat-intel";

export const metadata: Metadata = { title: "Threat Intelligence · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const zone = "Asia/Jakarta";
const RANGES = ["24h", "7d", "30d"] as const;
type MatchRange = (typeof RANGES)[number];
const SHOWN = 300;

/** Link Log Explorer untuk satu IOC: IP tunggal lewat filter IP, lainnya lewat frasa teks. CIDR tidak didukung Explorer. */
function logsHref(tenantId: string, range: MatchRange, ioc: IOC) {
  if (ioc.type === "ip") return ioc.value.includes("/") ? null : explorerHref(tenantId, { range, ip: ioc.value });
  return explorerHref(tenantId, { range, q: `"${ioc.value.replaceAll('"', "")}"` });
}

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const ti = t.threatIntel;
  const L = t.localeTag;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  const range: MatchRange = (RANGES as readonly string[]).includes(params.range as string) ? (params.range as MatchRange) : "24h";
  await auditView(session.userId, tenant.id, "threat_intel.view");

  const soft = (label: string) => (e: unknown) => {
    unstable_rethrow(e);
    console.error(`threat-intel ${label}:`, e instanceof Error ? e.message : "unknown");
    return null;
  };
  const [list, found] = await Promise.all([listIOCs(tenant.id), matchIOCs(tenant.id, range).catch(soft("matches"))]);
  const byId = new Map(list.iocs.map((i) => [i.id, i]));
  const live = list.iocs.filter((i) => i.enabled && !i.expired);
  const time = new Intl.DateTimeFormat(L, { timeZone: zone, day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  const date = new Intl.DateTimeFormat(L, { timeZone: zone, day: "2-digit", month: "short", year: "numeric" });

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <RangeTabs label={t.common.timeRange} options={{ "24h": t.ranges["24h"], "7d": t.ranges["7d"], "30d": t.ranges["30d"] }} value={range}
          href={(r) => `/threat-intel?tenant=${tenant.id}&range=${r}`} />
        {list.can_write && <span className="ml-auto"><AddIOCs tenantId={tenant.id} /></span>}
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard locale={L} label={ti.total} value={list.iocs.length} icon={ListChecks} hint={`/ ${list.limit.toLocaleString(L)}`} />
        <StatCard locale={L} label={ti.active} value={live.length} icon={Radar} />
        <StatCard locale={L} label={ti.matched} value={found?.matches.length ?? "–"} icon={Crosshair}
          color={found?.matches.length ? "var(--sev-high)" : undefined} />
        <StatCard locale={L} label={ti.matchedEvents} value={found?.matched_events ?? "–"} icon={ShieldAlert}
          color={found?.matched_events ? "var(--sev-critical)" : undefined} hint={found?.approximate ? ti.approximate : undefined} />
      </div>

      {!found ? <p role="alert" className="rounded-2xl border border-(--sev-critical) bg-card p-4">{ti.readError}</p> : (
        <div className="grid gap-5 xl:grid-cols-2">
          <Panel title={ti.matchesTitle} icon={Crosshair} description={ti.matchesDesc}>
            {found.matches.length === 0 ? <EmptyState text={list.iocs.length ? ti.noMatches : ti.noIocs} /> : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-left text-xs text-muted-foreground">
                    <tr><th className="py-2 pr-3 font-medium">{ti.indicator}</th><th className="py-2 pr-3 font-medium">{ti.severity}</th>
                      <th className="py-2 pr-3 text-right font-medium">{ti.hits}</th><th className="py-2 pr-3 font-medium">{ti.lastSeen}</th><th /></tr>
                  </thead>
                  <tbody className="divide-y">
                    {found.matches.map((m) => {
                      const ioc = byId.get(m.ioc_id);
                      if (!ioc) return null;
                      const href = logsHref(tenant.id, range, ioc);
                      return (
                        <tr key={m.ioc_id}>
                          <td className="max-w-64 py-2 pr-3">
                            <span className="block truncate font-mono text-xs" title={ioc.value}>{ioc.value}</span>
                            <span className="text-xs text-muted-foreground">{ti.types[ioc.type]}{ioc.description && ` · ${ioc.description}`}</span>
                          </td>
                          <td className="py-2 pr-3"><SeverityBadge severity={ioc.severity} /></td>
                          <td className="py-2 pr-3 text-right font-semibold tabular-nums">{m.hits.toLocaleString(L)}</td>
                          <td className="py-2 pr-3 text-xs whitespace-nowrap text-muted-foreground">{m.last_seen ? time.format(new Date(m.last_seen)) : "–"}</td>
                          <td className="py-2 text-right">{href && <Link href={href} className="text-xs whitespace-nowrap text-primary hover:underline">{ti.viewLogs} →</Link>}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel title={ti.eventsTitle} icon={ShieldAlert}>
            {found.events.length === 0 ? <EmptyState text={list.iocs.length ? ti.noMatches : ti.noIocs} /> : (
              <ul className="divide-y text-sm">
                {found.events.map(({ event: e, ioc_ids }) => (
                  <li key={e.event_id} className="space-y-1 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={e.severity} />
                      <span className="text-xs text-muted-foreground">{time.format(new Date(e.event_time))} · {e.source_name}</span>
                      {list.can_write && (
                        <Link href={`/incidents/new?tenant=${tenant.id}&event=${e.event_id}`} className="ml-auto text-xs text-primary hover:underline">
                          {t.incidents.createFromEvent}
                        </Link>
                      )}
                    </div>
                    <p className="truncate">{e.message || t.time.noMessage}</p>
                    <div className="flex flex-wrap gap-1.5 text-xs">
                      {[e.hostname, e.source_ip, e.destination_ip as string | undefined].filter(Boolean).map((v) => (
                        <span key={v} className="font-mono text-muted-foreground">{v}</span>
                      ))}
                      {ioc_ids.map((id) => byId.get(id)).filter(Boolean).map((ioc) => (
                        <span key={ioc!.id} className="rounded-md bg-(--sev-high)/15 px-1.5 py-0.5 font-mono">{ioc!.value}</span>
                      ))}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      <Panel title={ti.listTitle} icon={ListChecks}>
        {!list.can_write && <p className="mb-3 text-sm text-muted-foreground">{ti.readOnly}</p>}
        {list.iocs.length === 0 ? <EmptyState text={ti.noIocs} /> : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr>
                    <th className="py-2 pr-3 font-medium">{ti.indicator}</th><th className="py-2 pr-3 font-medium">{ti.type}</th>
                    <th className="py-2 pr-3 font-medium">{ti.severity}</th><th className="py-2 pr-3 font-medium">{ti.description}</th>
                    <th className="py-2 pr-3 font-medium">{ti.expires}</th><th className="py-2 pr-3 font-medium">{ti.addedBy}</th>
                    <th className="py-2 pr-3 font-medium">{ti.enabled}</th><th />
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {list.iocs.slice(0, SHOWN).map((i) => {
                    const expired = i.expired;
                    return (
                      <tr key={i.id} className={!i.enabled || expired ? "text-muted-foreground" : undefined}>
                        <td className="max-w-72 py-2 pr-3"><span className="block truncate font-mono text-xs" title={i.value}>{i.value}</span></td>
                        <td className="py-2 pr-3 text-xs whitespace-nowrap">{ti.types[i.type]}</td>
                        <td className="py-2 pr-3"><SeverityBadge severity={i.severity} /></td>
                        <td className="max-w-56 truncate py-2 pr-3 text-xs" title={i.description}>{i.description || "–"}</td>
                        <td className="py-2 pr-3 text-xs whitespace-nowrap">{expired ? ti.expired : i.expires_at ? date.format(new Date(i.expires_at)) : ti.never}</td>
                        <td className="py-2 pr-3 text-xs whitespace-nowrap">{i.created_by ?? "–"} · {date.format(new Date(i.created_at))}</td>
                        <td className="py-2 pr-3">
                          {list.can_write ? <IOCToggle tenantId={tenant.id} id={i.id} value={i.value} enabled={i.enabled} /> : (i.enabled ? "✓" : "–")}
                        </td>
                        <td className="py-2 text-right">{list.can_write && <IOCDelete tenantId={tenant.id} id={i.id} value={i.value} />}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {list.iocs.length > SHOWN && <p className="mt-3 text-xs text-muted-foreground">{ti.shown(SHOWN, list.iocs.length)}</p>}
          </>
        )}
      </Panel>
    </>
  );
}

export default function ThreatIntelPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="threatIntel"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
