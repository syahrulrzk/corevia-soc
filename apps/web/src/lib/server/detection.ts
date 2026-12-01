import "server-only";
import type { Severity } from "@/components/dashboard/types";
import { core } from "./core";

// Deteksi otomatis, alert, dan channel notifikasi lewat core-api (migrasi 018).

export type RuleFilters = { q?: string; severity?: string; source?: string; host?: string; ip?: string; category?: string; tactic?: string };
export type Rule = {
  id: string; name: string; description: string; kind: "threshold" | "ioc"; severity: Severity; enabled: boolean; filters: RuleFilters;
  group_by: string | null; threshold: number; window_minutes: number; suppress_minutes: number; mitre: string[]; template: string | null;
  last_run_at: string | null; last_error: string | null; open_alerts: number;
};
export type Template = Omit<Rule, "enabled" | "group_by" | "template" | "last_run_at" | "last_error" | "open_alerts"> & { group_by: string };
export type Channel = { id: string; name: string; kind: "webhook" | "telegram"; target: string; min_severity: Severity; enabled: boolean; last_sent_at: string | null; last_error: string | null };
export type Alert = {
  id: string; rule_id: string | null; rule_name: string; severity: Severity; title: string; group_value: string; status: "open" | "acknowledged" | "closed";
  event_count: number; first_seen: string; last_seen: string; event_ids: string[]; incident_id: string | null; incident_number: number | null;
  handled_by: string | null; updated_at: string;
};
/** Input dari form; nilai divalidasi ketat di core-api. */
export type RuleInput = {
  id?: string; name?: string; description?: string; kind?: string; severity?: string; enabled?: boolean; filters?: RuleFilters;
  group_by?: string; threshold?: number; window_minutes?: number; suppress_minutes?: number; mitre?: string[];
};
export type ChannelInput = { id?: string; name: string; kind: string; target: string; secret: string; min_severity: string; enabled: boolean };

const p = (tenantId: string, rest: string) => `/v1/tenants/${encodeURIComponent(tenantId)}${rest}`;

export const listDetections = (tenantId: string) =>
  core<{ rules: Rule[]; channels: Channel[]; templates: Template[]; can_manage: boolean; notify_ready: boolean }>(p(tenantId, "/detections"));
export const saveRule = (tenantId: string, body: RuleInput & { template?: string }) => core<{ id: string }>(p(tenantId, "/detections"), { method: "POST", body });
export const testRule = (tenantId: string, body: RuleInput & { template?: string }) =>
  core<{ findings: { group: string; severity: Severity; title: string; count: number }[] }>(p(tenantId, "/detections/test"), { method: "POST", body, timeoutMs: 30_000 });
export const deleteRule = (tenantId: string, id: string) => core<{ ok: boolean }>(p(tenantId, `/detections/${encodeURIComponent(id)}`), { method: "DELETE" });

export const listAlerts = (tenantId: string, status: string) =>
  core<{ alerts: Alert[]; counts: Record<string, number>; can_write: boolean }>(p(tenantId, `/alerts?status=${encodeURIComponent(status)}`));
export const setAlertStatus = (tenantId: string, id: string, status: string) =>
  core<{ ok: boolean }>(p(tenantId, `/alerts/${encodeURIComponent(id)}/status`), { method: "POST", body: { status } });
export const alertIncident = (tenantId: string, id: string) =>
  core<{ id: string; number: number }>(p(tenantId, `/alerts/${encodeURIComponent(id)}/incident`), { method: "POST", timeoutMs: 20_000 });

export const saveChannel = (tenantId: string, body: ChannelInput) => core<{ id: string }>(p(tenantId, "/channels"), { method: "POST", body });
export const deleteChannel = (tenantId: string, id: string) => core<{ ok: boolean }>(p(tenantId, `/channels/${encodeURIComponent(id)}`), { method: "DELETE" });
export const testChannel = (tenantId: string, id: string) =>
  core<{ ok: boolean }>(p(tenantId, `/channels/${encodeURIComponent(id)}/test`), { method: "POST", timeoutMs: 30_000 });
