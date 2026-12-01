import "server-only";
import type { Severity } from "@/components/dashboard/types";
import { core } from "./core";
import type { LogEvent } from "./search";

// IOC lewat core-api (migrasi 015). Pencocokan ke log juga di core-api, terhadap index tenant itu saja.

export type IOC = {
  id: string; type: "ip" | "domain" | "hash" | "url"; value: string; severity: Severity; description: string;
  enabled: boolean; expires_at: string | null; expired: boolean; created_by: string | null; created_at: string;
};
export type IOCMatches = {
  range: string; checked: number; matched_events: number; approximate: boolean;
  matches: { ioc_id: string; hits: number; last_seen: number }[];
  events: { event: LogEvent; ioc_ids: string[] }[]; // raw_event tidak dikirim (kosong)
};
const path = (tenantId: string, rest = "") => `/v1/tenants/${encodeURIComponent(tenantId)}/iocs${rest}`;

export const listIOCs = (tenantId: string) => core<{ iocs: IOC[]; can_write: boolean; limit: number }>(path(tenantId));
export const matchIOCs = (tenantId: string, range: "24h" | "7d" | "30d") => core<IOCMatches>(path(tenantId, `/matches?range=${range}`));
export const addIOCs = (tenantId: string, body: { items: { value: string; severity: string; description: string }[]; expires_days: number }) =>
  core<{ added: number; duplicates: number; invalid: string[]; invalid_count: number }>(path(tenantId), { method: "POST", body });
export const setIOCEnabled = (tenantId: string, id: string, enabled: boolean) =>
  core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(id)}/enabled`), { method: "POST", body: { enabled } });
export const deleteIOC = (tenantId: string, id: string) => core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(id)}`), { method: "DELETE" });
