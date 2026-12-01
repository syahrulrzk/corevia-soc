import { ShieldCheck, Users, UserCog } from "lucide-react";
import type { Metadata } from "next";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, StatCard } from "@/components/dashboard/parts";
import { InviteMember, RevokeMember, RoleSelect } from "@/components/member-controls";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";
import { listMembers } from "@/lib/server/members";

export const metadata: Metadata = { title: "Users · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;

const Avatar = ({ name }: { name: string }) => (
  <span aria-hidden="true" className="grid size-10 shrink-0 place-items-center rounded-full bg-secondary/20 font-semibold text-secondary">{name.slice(0, 2).toUpperCase()}</span>
);

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenants, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const u_ = t.users;
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric" });
  const isAdmin = await withContext({ userId: session.userId }, async (db) =>
    (await db.query<{ a: boolean }>("SELECT app_is_platform_admin() AS a")).rows[0].a);
  if (tenant) await auditView(session.userId, tenant.id, "members.view");

  const data = tenant ? await listMembers(tenant.id).catch((e) => {
    unstable_rethrow(e);
    console.error("members:", e instanceof Error ? e.message : "unknown");
    return null;
  }) : null;

  // Daftar semua pengguna hanya untuk Platform Admin (RLS admin_read).
  const users = isAdmin ? await withContext({ userId: session.userId }, async (db) =>
    (await db.query<{ id: string; username: string; is_platform_admin: boolean; created_at: Date; access: { tenant: string; role: string }[] }>(
      `SELECT u.id, u.username, u.is_platform_admin, u.created_at,
              coalesce(json_agg(json_build_object('tenant', t.name, 'role', m.role) ORDER BY t.name) FILTER (WHERE t.id IS NOT NULL), '[]') AS access
         FROM users u LEFT JOIN memberships m ON m.user_id = u.id LEFT JOIN tenants t ON t.id = m.tenant_id AND t.deleted_at IS NULL
        GROUP BY u.id ORDER BY u.created_at`)).rows) : [];

  return (
    <>
      {tenant && (
        <div className="flex flex-wrap items-center gap-2">
          <TenantSwitcher tenants={tenants} value={tenant.id} />
          {data?.can_invite && <span className="ml-auto"><InviteMember tenantId={tenant.id} tenantName={tenant.name} /></span>}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {data && <StatCard label={u_.membersCount} value={data.members.length} icon={Users} />}
        {data && <StatCard label={u_.tenantAdmins} value={data.members.filter((m) => m.role === "tenant_admin").length} icon={UserCog} />}
        {isAdmin && <StatCard label={u_.total} value={users.length} icon={Users} />}
        {isAdmin && <StatCard label={u_.admins} value={users.filter((u) => u.is_platform_admin).length} icon={ShieldCheck} />}
      </div>

      {!tenant ? <EmptyState text={t.common.noTenant} /> : (
        <Panel title={u_.members(tenant.name)} icon={UserCog}>
          {!data ? <p role="alert" className="text-sm">{t.common.readError}</p> : (
            <>
              {!data.can_manage && <p className="mb-3 text-sm text-muted-foreground">{u_.readOnly}</p>}
              {data.can_manage && !data.can_invite && <p className="mb-3 text-sm text-muted-foreground">{u_.inviteOff}</p>}
              {data.members.length === 0 ? <EmptyState text={u_.noMembers} /> : (
                <ul className="divide-y">
                  {data.members.map((m) => {
                    const self = m.id === session.userId;
                    return (
                      <li key={m.id} className="flex flex-wrap items-center gap-4 py-3">
                        <Avatar name={m.username} />
                        <span className="min-w-48 flex-1">
                          <span className="block font-medium">{m.username}{self && <span className="ml-2 text-xs text-muted-foreground">{t.common.you}</span>}</span>
                          <span className="text-xs text-muted-foreground">{u_.roleHelp[m.role]}</span>
                        </span>
                        {m.is_platform_admin && <span className="rounded-md bg-primary/15 px-2 py-0.5 text-xs font-medium">{u_.adminBadge}</span>}
                        {data.can_manage && !self ? (
                          <span className="flex items-center gap-1">
                            <RoleSelect tenantId={tenant.id} userId={m.id} username={m.username} role={m.role} />
                            <RevokeMember tenantId={tenant.id} tenantName={tenant.name} userId={m.id} username={m.username} />
                          </span>
                        ) : <span className="rounded-md border px-2 py-0.5 text-xs">{u_.roles[m.role] ?? m.role}</span>}
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          )}
        </Panel>
      )}

      {isAdmin && (
        <Panel title={u_.allUsers} icon={Users}>
          <ul className="divide-y">
            {users.map((u) => (
              <li key={u.id} className="flex flex-wrap items-center gap-4 py-3">
                <Avatar name={u.username} />
                <span className="min-w-48 flex-1">
                  <span className="block font-medium">{u.username}{u.id === session.userId && <span className="ml-2 text-xs text-muted-foreground">{t.common.you}</span>}</span>
                  <span className="text-xs text-muted-foreground">{u_.joined(date.format(u.created_at))}</span>
                </span>
                <span className="flex flex-wrap gap-1.5">
                  {u.is_platform_admin && <span className="rounded-md bg-primary/15 px-2 py-0.5 text-xs font-medium">{u_.adminBadge}</span>}
                  {u.access.map((a) => <span key={a.tenant} className="rounded-md border px-2 py-0.5 text-xs">{a.tenant} · {u_.roles[a.role] ?? a.role}</span>)}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <p className="text-xs text-muted-foreground">{u_.note}</p>
    </>
  );
}

export default function UsersPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="users"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
