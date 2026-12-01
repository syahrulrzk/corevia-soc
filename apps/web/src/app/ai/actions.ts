"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import * as api from "@/lib/server/ai";
import { CoreError } from "@/lib/server/core";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PROVIDERS = new Set(["anthropic", "openai", "gemini", "openai_compatible"]);
type Fail = { ok: false; error: string };

function failure(e: unknown): Fail {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    return { ok: false, error: e.code.startsWith("invalid") ? "invalid" : e.code };
  }
  if (e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")) return { ok: false, error: "timeout" };
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

function clean(input: api.SettingsInput): api.SettingsInput | null {
  const s = {
    enabled: Boolean(input.enabled), provider: String(input.provider ?? ""), base_url: String(input.base_url ?? "").trim().slice(0, 300),
    model: String(input.model ?? "").trim().slice(0, 200), api_key: String(input.api_key ?? "").trim().slice(0, 500), daily_limit: Number(input.daily_limit) || 50,
  };
  return PROVIDERS.has(s.provider) ? s : null;
}

export async function saveSettings(tenantId: string, input: api.SettingsInput): Promise<{ ok: true } | Fail> {
  const s = clean(input);
  if (!s || !(await visible(tenantId))) return { ok: false, error: s ? "notfound" : "invalid" };
  try {
    await api.aiSaveSettings(tenantId, s);
    revalidatePath("/ai");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function detectModels(tenantId: string, input: { provider: string; base_url: string; api_key: string }):
  Promise<{ ok: true; models: { id: string; name: string }[]; recommended: string } | (Fail & { message?: string })> {
  const s = clean({ ...input, enabled: false, model: "", daily_limit: 50 });
  if (!s || !(await visible(tenantId))) return { ok: false, error: s ? "notfound" : "invalid" };
  try {
    const r = await api.aiDetectModels(tenantId, { provider: s.provider, base_url: s.base_url, api_key: s.api_key });
    return { ok: true, ...r };
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof CoreError && e.code === "ai_rejected") return { ok: false, error: "ai_rejected", message: e.detail };
    return failure(e);
  }
}

export async function ask(tenantId: string, question: string, conversationId?: string) {
  const q = String(question ?? "").trim();
  if (!(await visible(tenantId))) return { ok: false as const, error: "notfound" };
  if (q.length < 2 || q.length > 4000 || (conversationId && !UUID.test(conversationId))) return { ok: false as const, error: "invalid" };
  try {
    const r = await api.aiAsk(tenantId, { question: q, ...(conversationId ? { conversation_id: conversationId } : {}) });
    revalidatePath("/ai");
    return { ok: true as const, ...r };
  } catch (e) {
    return failure(e);
  }
}
