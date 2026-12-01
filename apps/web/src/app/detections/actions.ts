"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/detection";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
type Fail = { ok: false; error: string; message?: string };

function failure(e: unknown): Fail {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: "conflict" };
    if (["search_failed", "notify_failed", "secret_key_missing"].includes(e.code)) return { ok: false, error: e.code };
    return { ok: false, error: "invalid" };
  }
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

// Validasi detail di core-api; di sini cukup bentuk dasar.
function cleanRule(r: api.RuleInput & { template?: string }) {
  const f = r.filters ?? {};
  const filters = Object.fromEntries(Object.entries(f).map(([k, v]) => [k, String(v ?? "").trim().slice(0, 300)]).filter(([, v]) => v));
  return {
    ...(r.id && UUID.test(r.id) ? { id: r.id } : {}), ...(r.template ? { template: String(r.template).slice(0, 50) } : {}),
    ...(r.name !== undefined ? {
      name: String(r.name).slice(0, 120), description: String(r.description ?? "").slice(0, 1000), kind: String(r.kind), severity: String(r.severity),
      enabled: Boolean(r.enabled), filters, group_by: String(r.group_by ?? ""), threshold: Number(r.threshold) || 1,
      window_minutes: Number(r.window_minutes) || 5, suppress_minutes: Number(r.suppress_minutes) || 60,
      mitre: (r.mitre ?? []).map((m) => String(m).trim()).filter(Boolean).slice(0, 10),
    } : {}),
  } as api.RuleInput & { template?: string };
}

export async function saveRule(tenantId: string, rule: api.RuleInput & { template?: string }): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  try {
    await api.saveRule(tenantId, cleanRule(rule));
    revalidatePath("/detections");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function testRule(tenantId: string, rule: api.RuleInput & { template?: string }) {
  if (!(await visible(tenantId))) return { ok: false as const, error: "notfound" };
  try {
    return { ok: true as const, ...(await api.testRule(tenantId, cleanRule(rule))) };
  } catch (e) {
    return failure(e);
  }
}

export async function removeRule(tenantId: string, id: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "notfound" };
  try {
    await api.deleteRule(tenantId, id);
    revalidatePath("/detections");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function saveChannel(tenantId: string, c: api.ChannelInput): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId))) return { ok: false, error: "notfound" };
  try {
    await api.saveChannel(tenantId, {
      ...(c.id && UUID.test(c.id) ? { id: c.id } : {}), name: String(c.name ?? "").slice(0, 100), kind: String(c.kind), target: String(c.target ?? "").trim().slice(0, 500),
      secret: String(c.secret ?? "").trim().slice(0, 200), min_severity: String(c.min_severity), enabled: Boolean(c.enabled),
    });
    revalidatePath("/detections");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function removeChannel(tenantId: string, id: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "notfound" };
  try {
    await api.deleteChannel(tenantId, id);
    revalidatePath("/detections");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function testChannel(tenantId: string, id: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "notfound" };
  try {
    await api.testChannel(tenantId, id);
    revalidatePath("/detections");
    return { ok: true };
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof CoreError && e.code === "notify_failed") return { ok: false, error: "notify_failed", message: e.detail };
    return failure(e);
  }
}
