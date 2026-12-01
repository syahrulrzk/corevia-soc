import { CircleCheck, Siren, UserX } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, RangeTabs, SeverityBadge, StatCard } from "@/components/dashboard/parts";
import { severityMeta } from "@/components/dashboard/types";
import { FormError, StatusBadge } from "@/components/incident-badges";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { buttonVariants } from "@/components/ui/button";
import { activeStatuses, statuses } from "@/lib/incidents";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { listIncidents } from "@/lib/server/incidents";

export const metadata: Metadata = { title: "Incidents · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const it = t.incidents;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, tenant.id, "incidents.view");

  const { rows, writable } = await listIncidents(tenant.id);
  const filters = ["active", "all", ...statuses] as const;
  const filter = filters.find((f) => f === params.status) ?? "active";
  const shown = rows.filter((r) => filter === "all" || (filter === "active" ? activeStatuses.includes(r.status) : r.status === filter));
  const active = rows.filter((r) => activeStatuses.includes(r.status));
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  const L = t.localeTag;
  const error = typeof params.error === "string" ? it.errors[params.error] : undefined;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant.id} />
        <RangeTabs label={it.status} value={filter} href={(s) => `/incidents?tenant=${tenant.id}&status=${s}`}
          options={Object.fromEntries(filters.map((f) => [f, f === "active" ? it.active : f === "all" ? it.all : it.statuses[f]]))} />
        {writable && <Link href={`/incidents/new?tenant=${tenant.id}`} className={buttonVariants({ className: "ml-auto" })}>{it.new}</Link>}
      </div>
      <FormError message={error} />
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard locale={L} label={it.kpiActive} value={active.length} icon={Siren} />
        <StatCard locale={L} label={it.kpiCritical} value={active.filter((r) => r.severity === "critical").length} color={severityMeta.critical.color} />
        <StatCard locale={L} label={it.kpiUnassigned} value={active.filter((r) => !r.assignee_id).length} icon={UserX} />
        <StatCard locale={L} label={it.kpiResolved} value={rows.length - active.length} icon={CircleCheck} />
      </div>
      {shown.length === 0 ? <EmptyState text={rows.length ? it.emptyFiltered : it.empty} /> : (
        <ul className="divide-y overflow-hidden rounded-2xl border bg-card shadow-sm shadow-black/[0.03]">
          {shown.map((r) => (
            <li key={r.id}>
              <Link href={`/incidents/${r.id}?tenant=${tenant.id}`} style={{ borderLeftColor: severityMeta[r.severity].color }}
                className="flex flex-wrap items-center gap-x-4 gap-y-1 border-l-4 px-4 py-3 hover:bg-muted/60">
                <span className="w-20 font-mono text-xs text-muted-foreground">{it.number(r.number)}</span>
                <span className="min-w-48 flex-1 font-medium">{r.title}</span>
                <SeverityBadge severity={r.severity} />
                <StatusBadge status={r.status} label={it.statuses[r.status]} />
                <span className="w-44 truncate text-sm text-muted-foreground">{r.assignee ?? it.unassigned}</span>
                <span className="w-32 text-right text-xs text-muted-foreground">{date.format(r.updated_at)}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export default function IncidentsPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="incidents"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
