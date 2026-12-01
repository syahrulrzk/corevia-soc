import { ScrollText } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel } from "@/components/dashboard/parts";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";

export const metadata: Metadata = { title: "Audit Log · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const timeFor = (tag: string) => new Intl.DateTimeFormat(tag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant: fallback } = await requireTenant(params.tenant);
  const { t } = await getT();
  const au = t.audit;
  const time = timeFor(t.localeTag);
  const isAdmin = await withContext({ userId: session.userId }, async (db) =>
    (await db.query<{ a: boolean }>("SELECT app_is_platform_admin() AS a")).rows[0].a);
  // Admin boleh melihat semua; selain admin wajib memilih tenant.
  const tenant = tenants.find((t) => t.id === params.tenant) ?? (isAdmin ? null : fallback);
  if (!isAdmin && !tenant) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, tenant?.id ?? null, "audit.view");

  const rows = await withContext({ userId: session.userId, tenantId: tenant?.id }, async (db) =>
    (await db.query<{ id: string; at: Date; action: string; detail: object; tenant: string | null; username: string | null }>(
      `SELECT a.id, a.at, a.action, a.detail, t.name AS tenant, u.username
         FROM audit_log a LEFT JOIN tenants t ON t.id = a.tenant_id LEFT JOIN users u ON u.id = a.actor_user_id
        WHERE ($1::uuid IS NULL OR a.tenant_id = $1) ORDER BY a.id DESC LIMIT 200`, [tenant?.id ?? null])).rows);

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <TenantSwitcher tenants={tenants} value={tenant?.id ?? ""} allLabel={isAdmin ? au.allActivity : undefined} />
        <span className="text-sm text-muted-foreground">{au.note}</span>
      </div>
      <Panel title={au.activity} icon={ScrollText}>
        {rows.length === 0 ? <EmptyState text={au.empty} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted-foreground"><tr className="border-b">
                <th className="py-2 pr-4 font-medium">{au.time}</th><th className="py-2 pr-4 font-medium">{au.user}</th>
                <th className="py-2 pr-4 font-medium">{au.action}</th><th className="py-2 pr-4 font-medium">{t.common.tenant}</th><th className="py-2 font-medium">{au.detail}</th>
              </tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className="border-b last:border-0">
                    <td className="py-2 pr-4 font-mono text-xs whitespace-nowrap text-muted-foreground">{time.format(r.at)}</td>
                    <td className="py-2 pr-4">{r.username ?? "-"}</td>
                    <td className="py-2 pr-4"><span className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-xs">{r.action}</span></td>
                    <td className="py-2 pr-4">{r.tenant ?? <span className="text-muted-foreground">{au.platform}</span>}</td>
                    <td className="max-w-md truncate py-2 font-mono text-xs text-muted-foreground" title={JSON.stringify(r.detail)}>
                      {Object.keys(r.detail).length ? JSON.stringify(r.detail) : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}

export default function AuditPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="audit">
        <Content searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
