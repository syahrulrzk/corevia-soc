import { Bell, LayoutTemplate, ScanEye } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, SeverityBadge } from "@/components/dashboard/parts";
import { severityMeta } from "@/components/dashboard/types";
import { ChannelEditor, ChannelTest, DeleteButton, RuleEditor, RuleToggle, TemplateButton } from "@/components/detection-controls";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { listDetections } from "@/lib/server/detection";

export const metadata: Metadata = { title: "Detection Rules · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const dt = t.detections;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, tenant.id, "detections.view");

  const d = await listDetections(tenant.id);
  const time = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  const used = new Set(d.rules.map((r) => r.template).filter(Boolean));
  const hasIOC = d.rules.some((r) => r.kind === "ioc");

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        {d.can_manage && <span className="ml-auto flex gap-2"><RuleEditor tenantId={tenant.id} /><ChannelEditor tenantId={tenant.id} /></span>}
      </div>
      {!d.can_manage && <p className="text-sm text-muted-foreground">{dt.readOnly}</p>}

      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <Panel title={dt.rules} icon={ScanEye}>
          {d.rules.length === 0 ? <EmptyState text={dt.noRules} /> : (
            <ul className="divide-y">
              {d.rules.map((r) => (
                <li key={r.id} className="flex flex-wrap items-start gap-3 py-3">
                  <span aria-hidden="true" className="mt-1.5 size-2.5 shrink-0 rounded-full" style={{ background: severityMeta[r.severity].color }} />
                  <div className="min-w-56 flex-1 space-y-0.5">
                    <p className="flex flex-wrap items-center gap-2 font-medium">
                      {r.name}
                      <span className="rounded-md border px-1.5 py-0.5 text-[11px] font-normal">{dt.kinds[r.kind]}</span>
                      <SeverityBadge severity={r.severity} />
                      {r.mitre.map((m) => <span key={m} className="rounded-md bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] font-normal">{m}</span>)}
                    </p>
                    <p className="text-sm text-muted-foreground">
                      {r.kind === "ioc" ? dt.iocCondition(r.window_minutes) : dt.condition(r.threshold, r.window_minutes, r.group_by ? dt.groups[r.group_by] : "")}
                      {r.filters.q && <> · <code className="font-mono text-xs">{r.filters.q}</code></>}
                      {r.filters.severity && <> · {dt.filterSeverity}: {r.filters.severity}</>}
                      {r.filters.tactic && <> · {r.filters.tactic}</>}
                      {r.filters.host && <> · {r.filters.host}</>}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {r.last_run_at ? dt.lastRun(time.format(new Date(r.last_run_at))) : dt.neverRun}
                      {r.open_alerts > 0 && <> · <Link href={`/alerts?tenant=${tenant.id}`} className="text-primary hover:underline">{dt.openAlerts(r.open_alerts)}</Link></>}
                    </p>
                    {r.last_error && <p role="alert" className="text-xs text-destructive">{r.last_error}</p>}
                  </div>
                  {d.can_manage ? (
                    <span className="flex items-center gap-1">
                      <RuleToggle tenantId={tenant.id} rule={r} />
                      <RuleEditor tenantId={tenant.id} rule={r} />
                      <DeleteButton tenantId={tenant.id} id={r.id} kind="rule" name={r.name} />
                    </span>
                  ) : <span className="text-xs text-muted-foreground">{r.enabled ? dt.enabled : "–"}</span>}
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <div className="space-y-5">
          {d.can_manage && (
            <Panel title={dt.templates} icon={LayoutTemplate}>
              <div className="space-y-2">
                {d.templates.map((tp) => (
                  <TemplateButton key={tp.id} tenantId={tenant.id} template={tp} added={used.has(tp.id) || (tp.kind === "ioc" && hasIOC)} />
                ))}
              </div>
            </Panel>
          )}
          <Panel title={dt.channels} icon={Bell}>
            {!d.notify_ready && <p className="mb-2 text-xs text-destructive">{dt.notifyOff}</p>}
            {d.channels.length === 0 ? <EmptyState text={dt.noChannels} /> : (
              <ul className="divide-y">
                {d.channels.map((c) => (
                  <li key={c.id} className="space-y-1.5 py-3">
                    <div className="flex items-center gap-2">
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">{c.name}{!c.enabled && <span className="ml-2 text-xs font-normal text-muted-foreground">({t.ai.off})</span>}</span>
                        <span className="block truncate font-mono text-xs text-muted-foreground">{dt.kindsChannel[c.kind]} · {c.target}</span>
                      </span>
                      {d.can_manage && <><ChannelEditor tenantId={tenant.id} channel={c} /><DeleteButton tenantId={tenant.id} id={c.id} kind="channel" name={c.name} /></>}
                    </div>
                    <p className="text-xs text-muted-foreground">{dt.minSeverity}: {severityMeta[c.min_severity].label}+ · {c.last_sent_at ? dt.lastSent(time.format(new Date(c.last_sent_at))) : dt.neverSent}</p>
                    {c.last_error && <p role="alert" className="text-xs text-destructive">{c.last_error}</p>}
                    {d.can_manage && <ChannelTest tenantId={tenant.id} id={c.id} />}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}

export default function DetectionsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="detections"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
