import "server-only";
import { core } from "./core";

// AI SOC lewat core-api (migrasi 016). API key tidak pernah kembali ke web; hanya 4 karakter terakhir.

export type AISettings = { enabled: boolean; provider: string; base_url: string | null; model: string; key_hint: string | null; daily_limit: number };
export type AIStep = { tool: string; input: Record<string, unknown>; summary: string; error?: boolean };
export type AIUsage = { input_tokens: number; output_tokens: number; cache_read_tokens?: number };
export type AIMessage = {
  id: number; question: string; answer: string; steps: AIStep[]; status: "ok" | "error" | "refused";
  provider: string; model: string; usage: AIUsage; created_at: string;
};
export type AIOverview = {
  settings: AISettings | null; can_manage: boolean; used_today: number; providers: string[]; secret_ready: boolean;
  conversations: { id: string; title: string; updated_at: string }[];
};
export type SettingsInput = { enabled: boolean; provider: string; base_url: string; model: string; api_key: string; daily_limit: number };

const path = (tenantId: string, rest = "") => `/v1/tenants/${encodeURIComponent(tenantId)}/ai${rest}`;

export const aiOverview = (tenantId: string) => core<AIOverview>(path(tenantId));
export const aiConversation = (tenantId: string, id: string) =>
  core<{ id: string; title: string; messages: AIMessage[] }>(path(tenantId, `/conversations/${encodeURIComponent(id)}`));
export const aiSaveSettings = (tenantId: string, body: SettingsInput) => core<{ ok: boolean }>(path(tenantId, "/settings"), { method: "PUT", body });
export const aiDetectModels = (tenantId: string, body: { provider: string; base_url: string; api_key: string }) =>
  core<{ models: { id: string; name: string }[]; recommended: string }>(path(tenantId, "/models"), { method: "POST", body, timeoutMs: 30_000 });
// Investigasi bisa berjalan sampai 150 detik di core-api.
export const aiAsk = (tenantId: string, body: { conversation_id?: string; question: string }) =>
  core<Omit<AIMessage, "id" | "question" | "created_at"> & { conversation_id: string }>(path(tenantId, "/ask"), { method: "POST", body, timeoutMs: 175_000 });
