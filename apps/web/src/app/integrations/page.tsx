import { CircleAlert, CircleCheck, CircleX, KeyRound, Plug, PlugZap, Power, Server, Terminal } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, StatCard } from "@/components/dashboard/parts";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { DeleteIntegration } from "@/components/integration-delete";
import { Button } from "@/components/ui/button";
import { WazuhModal } from "@/components/wazuh-form";
import { wazuhLabels } from "@/lib/labels";
import type { Dict } from "@/lib/i18n/dictionaries";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { listAgents, listIntegrations, type Agent } from "@/lib/server/integrations";
import { ago, isFresh } from "@/lib/time";
import { testConnection, toggleIntegration } from "./actions";

export const metadata: Metadata = { title: "Integrations · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;

const FRESH_MS = 15 * 60_000;

const statusTone: Record<string, string> = { active: "var(--status-good)", disconnected: "var(--sev-critical)", never_connected: "var(--sev-low)" };

function AgentsTable({ agents, t }: { agents: Agent[]; t: Dict }) {
  const w = t.wazuh;
  if (agents.length === 0) return <EmptyState text={w.agentsEmpty} />;
  const count = (s: string) => agents.filter((a) => a.status === s).length;
  return (
    <>
      <p className="mb-3 flex flex-wrap gap-3 text-xs text-muted-foreground">
        {(["active", "disconnected", "never_connected"] as const).map((s) => (
          <span key={s} className="flex items-center gap-1.5">
            <span aria-hidden="true" className="size-2 rounded-full" style={{ background: statusTone[s] }} />{w.agentStatus[s]}: {count(s)}
          </span>
        ))}
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-muted-foreground">
            <tr>{w.agentCols.map((c) => <th key={c} scope="col" className="px-2 py-2 font-medium">{c}</th>)}</tr>
          </thead>
          <tbody className="divide-y">
            {agents.map((a) => (
              <tr key={`${a.integration_id}-${a.id}`}>
                <td className="px-2 py-2"><span className="font-medium">{a.name}</span> <span className="font-mono text-xs text-muted-foreground">#{a.id}</span>
                  {a.groups.length > 0 && <span className="block text-xs text-muted-foreground">{a.groups.join(", ")}</span>}</td>
                <td className="px-2 py-2 font-mono text-xs">{a.ip ?? "—"}</td>
                <td className="px-2 py-2">
                  <span className="flex items-center gap-1.5 text-xs">
                    <span aria-hidden="true" className="size-2 rounded-full" style={{ background: statusTone[a.status] ?? "var(--muted-foreground)" }} />
                    {w.agentStatus[a.status] ?? a.status}
                  </span>
                </td>
                <td className="px-2 py-2 text-xs">{[a.os_name, a.os_version].filter(Boolean).join(" ") || "—"}</td>
                <td className="px-2 py-2 text-xs">{a.version?.replace(/^Wazuh /, "") ?? "—"}</td>
                <td className="px-2 py-2 text-xs text-muted-foreground">{ago(a.last_keepalive, t)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const it = t.integrations;
  const w = t.wazuh;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, tenant.id, "integrations.view");

  const [{ integrations: list, can_manage }, { agents }] = await Promise.all([listIntegrations(tenant.id), listAgents(tenant.id)]);
  const fresh = (i: (typeof list)[number]) => isFresh(i.last_data_at, FRESH_MS);
  const active = list.filter(fresh).length;
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric" });
  const stamp = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  const typeLabel: Record<string, string> = { wazuh: "Wazuh", generic: it.generic };
  const error = typeof params.error === "string" ? w.errors[params.error] ?? w.errors.invalid : undefined;
  const notice = error ? null : params.created ? w.created : params.updated ? w.updated : params.deleted ? w.deleted : params.tested ? w.testQueued : null;
  const labels = wazuhLabels(t);

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <div className="ml-auto">
          {can_manage ? <WazuhModal tenantId={tenant.id} tenantName={tenant.name} labels={labels} />
            : <Button disabled>{labels.add}</Button>}
        </div>
      </div>
      {(error || notice) && (
        <p role={error ? "alert" : "status"} className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-sm ${error ? "border-destructive/40 text-destructive" : ""}`}>
          {error ? <CircleAlert className="size-4 shrink-0" aria-hidden="true" /> : <CircleCheck className="size-4 shrink-0 text-(--status-good)" aria-hidden="true" />}
          {error ?? notice}
        </p>
      )}
      <div className="grid grid-cols-3 gap-3">
        <StatCard locale={t.localeTag} label={it.total} value={list.length} icon={Plug} />
        <StatCard locale={t.localeTag} label={it.active} value={active} color="var(--status-good)" />
        <StatCard locale={t.localeTag} label={it.silent} value={list.length - active} color="var(--sev-critical)" />
      </div>
      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title={it.sources} icon={PlugZap} className="xl:col-span-2">
          {list.length === 0 ? <EmptyState text={t.dashboard.noIntegrations} /> : (
            <ul className="space-y-3">
              {list.map((i) => {
                const ok = fresh(i);
                const p = i.pull;
                const testing = p?.test_requested_at && (!p.test_at || p.test_requested_at > p.test_at);
                return (
                  <li key={i.id} id={`integration-${i.id}`} className="scroll-mt-24 rounded-xl border bg-background/40 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-4">
                      <span className="grid size-10 place-items-center rounded-xl bg-muted text-secondary"><Plug className="size-4" aria-hidden="true" /></span>
                      <span className="min-w-40 flex-1">
                        <span className="block font-medium">{i.name}</span>
                        <span className="text-xs text-muted-foreground">
                          {typeLabel[i.source_type] ?? i.source_type} · {p ? it.pull : it.push} · {it.created(date.format(new Date(i.created_at)))}
                        </span>
                      </span>
                      <span className="text-xs text-muted-foreground">{t.dashboard.lastData(ago(i.last_data_at, t))}</span>
                      <span className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ${ok ? "bg-(--status-good)/12" : "bg-(--sev-critical)/12"}`}>
                        <span aria-hidden="true" className="size-1.5 rounded-full" style={{ background: ok ? "var(--status-good)" : "var(--sev-critical)" }} />
                        {!i.enabled ? t.dashboard.disabled : ok ? t.dashboard.active : t.dashboard.silent}
                      </span>
                    </div>
                    {p && (
                      <div className="mt-3 space-y-2 border-t pt-3 text-xs">
                        <p className="text-muted-foreground">
                          <span className="font-mono">{p.url}</span> · <span className="font-mono">{p.index_pattern}</span> · {it.pulled(p.pulled_total)}
                        </p>
                        <p className="text-muted-foreground">{w.mappingLabel(p.mapping, p.agent_group, p.mapped_agents)}</p>
                        <p className="text-muted-foreground">
                          {p.live_from && <>{w.liveSince(stamp.format(new Date(p.live_from)))} · </>}
                          {p.backfill_days === 0 ? w.backfillOff : p.backfill_done ? w.backfillDone(p.backfill_days)
                            : w.backfillRunning(p.backfill_position ? stamp.format(new Date(p.backfill_position)) : "…")}
                        </p>
                        {p.mapping_conflicts > 0 && (
                          <p role="alert" className="flex items-start gap-1.5 text-destructive"><CircleAlert className="mt-px size-3.5 shrink-0" aria-hidden="true" />{w.conflicts(p.mapping_conflicts)}</p>
                        )}
                        {p.failing && p.last_error && (
                          <p className="flex items-start gap-1.5 text-destructive"><CircleAlert className="mt-px size-3.5 shrink-0" aria-hidden="true" />
                            <span>{it.pullError}: <span className="break-all">{p.last_error}</span></span></p>
                        )}
                        {p.agents_error && (
                          <p className="flex items-start gap-1.5 text-destructive"><CircleAlert className="mt-px size-3.5 shrink-0" aria-hidden="true" />
                            <span>{w.agentsError}: <span className="break-all">{p.agents_error}</span></span></p>
                        )}
                        {p.test_result && p.test_at && (
                          <div className="rounded-lg bg-muted/50 p-2">
                            <p className="mb-1 text-muted-foreground">{w.testAt(ago(p.test_at, t))}</p>
                            <ul className="space-y-1">
                              {Object.entries(p.test_result).map(([k, c]) => (
                                <li key={k} className="flex items-start gap-1.5">
                                  {c.ok ? <CircleCheck className="mt-px size-3.5 shrink-0 text-(--status-good)" aria-label="OK" />
                                    : <CircleX className="mt-px size-3.5 shrink-0 text-destructive" aria-label="Gagal" />}
                                  <span><span className="font-medium">{w.checks[k] ?? k}:</span> <span className="break-all">{c.detail}</span></span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                    {can_manage && (
                      <div className="mt-3 flex flex-wrap items-center gap-2 border-t pt-3">
                        {p && (
                          <form action={testConnection}>
                            <input type="hidden" name="tenant" value={tenant.id} />
                            <input type="hidden" name="id" value={i.id} />
                            <Button type="submit" size="sm" variant="outline" disabled={!!testing}>{testing ? w.testing : w.test}</Button>
                          </form>
                        )}
                        {p && <WazuhModal tenantId={tenant.id} tenantName={tenant.name} integrationId={i.id} labels={labels} variant="icon" />}
                        <form action={toggleIntegration}>
                          <input type="hidden" name="tenant" value={tenant.id} />
                          <input type="hidden" name="id" value={i.id} />
                          <input type="hidden" name="enabled" value={String(!i.enabled)} />
                          <Button type="submit" size="sm" variant="ghost"><Power aria-hidden="true" />{i.enabled ? w.disable : w.enable}</Button>
                        </form>
                        <span className="ml-auto">
                          <DeleteIntegration tenantId={tenant.id} id={i.id} name={i.name} labels={w.remove} errors={w.errors} />
                        </span>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>
        <Panel title={it.howTo} icon={Terminal}>
          <ol className="space-y-3 text-sm">
            <li className="flex gap-2"><KeyRound className="mt-0.5 size-4 shrink-0 text-secondary" aria-hidden="true" /><span>{it.step1[0]}<code className="font-mono">ingestctl</code>{it.step1[1]}</span></li>
            <li className="flex gap-2"><CircleCheck className="mt-0.5 size-4 shrink-0 text-secondary" aria-hidden="true" /><span>{it.step2}</span></li>
          </ol>
          <pre className="mt-4 overflow-x-auto rounded-xl bg-muted p-3 font-mono text-xs">{`POST /v1/events
Authorization: Bearer cvk_...
[{"severity":"high","message":"..."}]`}</pre>
          <p className="mt-3 text-xs text-muted-foreground">{it.note}</p>
        </Panel>
      </div>
      <Panel title={w.agents} icon={Server}>
        <AgentsTable agents={agents} t={t} />
      </Panel>
    </>
  );
}

export default function IntegrationsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="integrations">
        <Content searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
