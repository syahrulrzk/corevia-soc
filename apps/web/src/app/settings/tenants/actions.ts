"use server";

import { revalidatePath } from "next/cache";
import { redirect, unstable_rethrow } from "next/navigation";
import { isRetention } from "@/lib/retention";
import { requireSession, requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import { withContext } from "@/lib/server/db";
import * as api from "@/lib/server/integrations";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
type Result = { ok: true; id?: string } | { ok: false; error: string };

const field = (fd: FormData, key: string) => {
  const v = fd.get(key);
  return typeof v === "string" ? v.trim() : "";
};

function failure(e: unknown): Result {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: "conflict" };
    return { ok: false, error: e.code === "confirm_mismatch" ? "confirm" : "invalid" };
  }
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

/** Buat tenant (Platform Admin; app_create_tenant). */
export async function addTenant(input: { name: string; slug: string; retention_days: number }): Promise<Result> {
  await requireSession();
  const slug = String(input.slug ?? "").trim().toLowerCase();
  const name = String(input.name ?? "").trim();
  const retention = Number(input.retention_days) || 30;
  if (!/^[a-z0-9-]{2,63}$/.test(slug) || name.length < 2 || name.length > 100 || !isRetention(retention)) return { ok: false, error: "invalid" };
  try {
    const { id } = await api.createTenant({ slug, name, retention_days: retention });
    revalidatePath("/settings/tenants");
    return { ok: true, id };
  } catch (e) {
    return failure(e);
  }
}

/** Ubah nama tenant (Platform Admin atau Tenant Admin; app_update_tenant). */
export async function renameTenant(tenantId: string, name: string): Promise<Result> {
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  try {
    await api.updateTenant(tenantId, String(name ?? "").trim().slice(0, 100));
    revalidatePath("/settings/tenants");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

/** Hapus tenant (Platform Admin, wajib slug; app_delete_tenant). */
export async function removeTenant(tenantId: string, confirm: string): Promise<Result> {
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  try {
    await api.deleteTenant(tenantId, String(confirm ?? ""));
    revalidatePath("/settings/tenants");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

/** Izin (Platform Admin / Tenant Admin) dan audit ditegakkan di app_set_retention(). */
export async function setRetention(fd: FormData) {
  const session = await requireSession();
  const tenantId = field(fd, "tenant");
  const days = Number(field(fd, "days"));
  if (!UUID.test(tenantId) || !isRetention(days)) redirect("/settings/tenants?error=invalid");

  const back = (q: string) => `/settings/tenants?${q}&tenant=${tenantId}#tenant-${tenantId}`;
  let outcome: string;
  try {
    outcome = await withContext({ userId: session.userId, tenantId }, async (db) => {
      const row = (await db.query<{ slug: string; retention_days: number }>(
        "SELECT slug, retention_days FROM tenants WHERE id = $1", [tenantId])).rows[0];
      if (!row) return "error=forbidden";
      // Memperpendek retensi menghapus data: wajib ketik slug tenant (design.md §6).
      if (days < row.retention_days && field(fd, "confirm") !== row.slug) return "error=confirm";
      await db.query("SELECT app_set_retention($1, $2)", [tenantId, days]);
      return "saved=1";
    });
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "42501") outcome = "error=forbidden";
    else if (code === "23514") outcome = "error=invalid";
    else throw e;
  }
  redirect(back(outcome));
}
