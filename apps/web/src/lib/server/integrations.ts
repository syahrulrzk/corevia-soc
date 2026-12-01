import "server-only";
import { core } from "./core";

// Integrasi lewat core-api. Kredensial hanya dikirim saat membuat; tidak pernah dibaca kembali.

export type Check = { ok: boolean; detail: string };
export type Pull = {
  url: string; index_pattern: string; pulled_total: number; last_success_at: string | null; last_error: string | null; failing: boolean;
  mapping: "all" | "group" | "ids"; agent_group: string | null; mapped_agents: number; mapping_conflicts: number;
  api_configured: boolean; agents_synced_at: string | null; agents_error: string | null;
  test_requested_at: string | null; test_at: string | null; test_result: Record<string, Check> | null;
  live_from: string | null; backfill_days: number; backfill_position: string | null; backfill_done: boolean;
};
export type Integration = {
  id: string; name: string; source_type: string; enabled: boolean; created_at: string; last_data_at: string | null; pull: Pull | null;
};
export type Agent = {
  integration_id: string; id: string; name: string; ip: string | null; status: string; os_name: string | null; os_version: string | null;
  version: string | null; groups: string[]; last_keepalive: string | null; synced_at: string;
};

const t = (id: string) => `/v1/tenants/${encodeURIComponent(id)}`;

export const listIntegrations = (tenantId: string) =>
  core<{ integrations: Integration[]; can_manage: boolean }>(`${t(tenantId)}/integrations`);

export const listAgents = (tenantId: string) => core<{ agents: Agent[] }>(`${t(tenantId)}/wazuh/agents`);

export const requestTest = (tenantId: string, id: string) =>
  core<{ queued: boolean }>(`${t(tenantId)}/integrations/${encodeURIComponent(id)}/test`, { method: "POST" });

export type WazuhInput = {
  name: string; indexer_url: string; indexer_username: string; indexer_password: string; index_pattern: string;
  ca_pem: string; insecure_tls: boolean; interval_seconds: number; mapping: string; agent_group: string; agent_ids: string[];
  api_url: string; api_username: string; api_password: string; backfill_days: number;
};

export const createWazuh = (tenantId: string, body: WazuhInput) =>
  core<{ id: string }>(`${t(tenantId)}/integrations/wazuh`, { method: "POST", body });

export const createTenant = (body: { slug: string; name: string; retention_days: number }) =>
  core<{ id: string }>("/v1/tenants", { method: "POST", body });

export type WazuhConfig = {
  name: string; enabled: boolean; indexer_url: string; indexer_username: string; index_pattern: string; has_ca: boolean;
  insecure_tls: boolean; interval_seconds: number; mapping: "all" | "group" | "ids"; agent_group: string | null; agent_ids: string[];
  api_url: string | null; api_username: string | null; backfill_days: number;
};

const integ = (tenantId: string, id: string) => `${t(tenantId)}/integrations/${encodeURIComponent(id)}`;

export const getWazuh = (tenantId: string, id: string) => core<{ config: WazuhConfig; can_manage: boolean }>(integ(tenantId, id));

export const updateWazuh = (tenantId: string, id: string, body: WazuhInput & { ca_mode: string; api_mode: string }) =>
  core<{ ok: boolean }>(`${integ(tenantId, id)}/wazuh`, { method: "PUT", body });

export const setEnabled = (tenantId: string, id: string, enabled: boolean) =>
  core<{ ok: boolean }>(`${integ(tenantId, id)}/enabled`, { method: "POST", body: { enabled } });

export const deleteIntegration = (tenantId: string, id: string, confirm: string) =>
  core<{ ok: boolean }>(integ(tenantId, id), { method: "DELETE", body: { confirm } });

export const updateTenant = (tenantId: string, name: string) => core<{ ok: boolean }>(t(tenantId), { method: "PATCH", body: { name } });

export const deleteTenant = (tenantId: string, confirm: string) => core<{ ok: boolean }>(t(tenantId), { method: "DELETE", body: { confirm } });
