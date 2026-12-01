import "server-only";
import { redirect } from "next/navigation";
import { core, type Me } from "./core";
import { withContext } from "./db";
import { getSession, redis } from "./session";

/** Sesi wajib ada; daftar tenant dari core-api (RLS); parameter hanya memilih dari daftar itu. */
export async function requireTenant(requested: unknown) {
  const session = await getSession();
  if (!session) redirect("/login");
  const { tenants } = await core<Me>("/v1/me");
  return { session, tenants, tenant: tenants.find((t) => t.id === requested) ?? tenants[0] };
}

export async function requireSession() {
  const session = await getSession();
  if (!session) redirect("/login");
  return session;
}

/** Catat akses halaman per tenant, paling sering sekali per 30 menit per user. */
export async function auditView(userId: string, tenantId: string | null, action: string) {
  const fresh = await redis().set(`corevia:view:${userId}:${action}:${tenantId ?? "-"}`, "1", "EX", 1800, "NX");
  if (!fresh) return;
  await withContext({ userId, tenantId: tenantId ?? undefined }, (db) =>
    db.query("INSERT INTO audit_log (tenant_id, actor_user_id, action) VALUES ($1, $2, $3)", [tenantId, userId, action]));
}
