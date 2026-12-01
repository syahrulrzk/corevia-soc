"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/members";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLES = new Set(["tenant_admin", "soc_analyst", "security_engineer", "viewer"]);
type Fail = { ok: false; error: string };

function failure(e: unknown): Fail {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: "conflict" };
    if (e.status === 502) return { ok: false, error: "unavailable" };
    if (e.status === 503) return { ok: false, error: "disabled" };
    return { ok: false, error: "invalid" };
  }
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

/** Undang/tambah anggota. Password sementara (jika akun baru) dikembalikan sekali ke pengundang saja. */
export async function invite(tenantId: string, email: string, role: string):
  Promise<{ ok: true; status: "added" | "linked" | "created"; password?: string } | Fail> {
  const e = String(email ?? "").trim().toLowerCase();
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  if (!ROLES.has(role) || e.length > 254 || !/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(e)) return { ok: false, error: "invalid" };
  try {
    const r = await api.inviteMember(tenantId, e, role);
    revalidatePath("/settings/users");
    return { ok: true, status: r.status, password: r.temporary_password };
  } catch (err) {
    return failure(err);
  }
}

export async function changeRole(tenantId: string, userId: string, role: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(userId)) return { ok: false, error: "notfound" };
  if (!ROLES.has(role)) return { ok: false, error: "invalid" };
  try {
    await api.setMemberRole(tenantId, userId, role);
    revalidatePath("/settings/users");
    return { ok: true };
  } catch (err) {
    return failure(err);
  }
}

export async function revoke(tenantId: string, userId: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(userId)) return { ok: false, error: "notfound" };
  try {
    await api.removeMember(tenantId, userId);
    revalidatePath("/settings/users");
    return { ok: true };
  } catch (err) {
    return failure(err);
  }
}
