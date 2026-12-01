"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/threat-intel";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const EXPIRY = new Set([0, 7, 30, 90, 365]);
type Fail = { ok: false; error: string; invalid?: string[] };

function failure(e: unknown): Fail {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: e.code === "limit" ? "limit" : "invalid" };
    return { ok: false, error: "invalid" };
  }
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

/** Satu indikator per baris atau dipisah koma/spasi. Validasi dan normalisasi dilakukan core-api. */
export async function addIOCs(tenantId: string, input: { text: string; severity: string; description: string; expiresDays: number }):
  Promise<{ ok: true; added: number; duplicates: number; invalid: string[]; invalidCount: number } | Fail> {
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  const values = [...new Set(String(input.text ?? "").split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean))];
  const description = String(input.description ?? "").trim();
  if (values.length === 0 || !SEVERITIES.has(input.severity) || !EXPIRY.has(Number(input.expiresDays)) || description.length > 500) return { ok: false, error: "invalid" };
  if (values.length > 1000) return { ok: false, error: "tooMany" };
  try {
    const r = await api.addIOCs(tenantId, {
      items: values.map((value) => ({ value: value.slice(0, 500), severity: input.severity, description })), expires_days: Number(input.expiresDays),
    });
    revalidatePath("/threat-intel");
    return { ok: true, added: r.added, duplicates: r.duplicates, invalid: r.invalid, invalidCount: r.invalid_count };
  } catch (e) {
    return failure(e);
  }
}

export async function toggleIOC(tenantId: string, id: string, enabled: boolean): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "notfound" };
  try {
    await api.setIOCEnabled(tenantId, id, Boolean(enabled));
    revalidatePath("/threat-intel");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function removeIOC(tenantId: string, id: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "notfound" };
  try {
    await api.deleteIOC(tenantId, id);
    revalidatePath("/threat-intel");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}
