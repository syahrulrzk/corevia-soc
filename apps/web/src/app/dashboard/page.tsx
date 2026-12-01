import type { Metadata } from "next";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { Dashboard } from "@/components/dashboard/dashboard";
import { EmptyState } from "@/components/dashboard/parts";
import { ranges, type Range } from "@/components/dashboard/types";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";
import { dashboardData } from "@/lib/server/search";

export const metadata: Metadata = { title: "SOC Dashboard · COREVIA SOC" };

type Params = Promise<Record<string, string | string[] | undefined>>;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  const range: Range = typeof params.range === "string" && Object.hasOwn(ranges, params.range) ? (params.range as Range) : "24h";

  await auditView(session.userId, tenant.id, "dashboard.view");
  const integrations = await withContext({ userId: session.userId, tenantId: tenant.id }, async (db) =>
    (await db.query<{ id: string; name: string }>("SELECT id, name FROM integrations WHERE tenant_id = $1 AND enabled ORDER BY name", [tenant.id])).rows);
  const data = await dashboardData(tenant.id, range, integrations, t).catch((error) => {
    unstable_rethrow(error);
    console.error("dashboard:", error instanceof Error ? error.message : "unknown");
    return null;
  });
  if (!data) return <p role="alert" className="rounded-2xl border border-(--sev-critical) bg-card p-4">{t.common.readError}</p>;
  return <Dashboard tenants={tenants} tenantId={tenant.id} range={range} data={data} />;
}

export default function DashboardPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="dashboard">
        <Content searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
