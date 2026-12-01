import "server-only";
import type { Severity } from "@/components/dashboard/types";
import type { Status } from "@/lib/incidents";
import { core, CoreError } from "./core";
import type { LogEvent } from "./search";

// Semua akses insiden lewat core-api (izin ditegakkan PostgreSQL di belakangnya).

export type IncidentRow = {
  id: string; number: number; title: string; description: string; severity: Severity; status: Status;
  assignee_id: string | null; assignee: string | null; created_by: string | null; created_at: Date; updated_at: Date;
};
type Wire<T> = { [K in keyof T]: T[K] extends Date ? string : T[K] };
const row = (r: Wire<IncidentRow>): IncidentRow => ({ ...r, created_at: new Date(r.created_at), updated_at: new Date(r.updated_at) });
const path = (tenantId: string, rest = "") => `/v1/tenants/${encodeURIComponent(tenantId)}/incidents${rest}`;

export async function listIncidents(tenantId: string) {
  const r = await core<{ incidents: Wire<IncidentRow>[]; can_write: boolean }>(path(tenantId));
  return { rows: r.incidents.map(row), writable: r.can_write };
}

type History = { id: number; at: Date; action: string; detail: { changes?: Record<string, [string | null, string | null]> }; username: string | null };
type Note = { id: number; body: string; author: string | null; created_at: Date };

/** null jika insiden tidak ada atau tenant tidak boleh diakses (core-api menjawab 404). */
export async function incidentDetail(tenantId: string, id: string) {
  try {
    const r = await core<{
      incident: Wire<IncidentRow>; can_write: boolean; assignable_users: { id: string; username: string }[];
      event_ids: string[] | null; events: LogEvent[]; notes: Wire<Note>[]; history: Wire<History>[];
    }>(path(tenantId, `/${encodeURIComponent(id)}`));
    return {
      incident: row(r.incident), writable: r.can_write, users: r.assignable_users, events: r.events,
      notes: r.notes.map((n) => ({ ...n, created_at: new Date(n.created_at) })),
      history: r.history.map((h) => ({ ...h, at: new Date(h.at) })),
    };
  } catch (e) {
    if (e instanceof CoreError && e.status === 404) return null;
    throw e;
  }
}

/** Satu event milik tenant, atau null. */
export async function getEvent(tenantId: string, eventId: string) {
  try {
    return (await core<{ event: LogEvent }>(`/v1/tenants/${encodeURIComponent(tenantId)}/events/${encodeURIComponent(eventId)}`)).event;
  } catch (e) {
    if (e instanceof CoreError && e.status === 404) return null;
    throw e;
  }
}

export const createIncident = (tenantId: string, body: { title: string; description: string; severity: string; event_id?: string }) =>
  core<{ id: string; number: number }>(path(tenantId), { method: "POST", body });

export const updateIncident = (tenantId: string, id: string, body: { status: string; severity: string; assignee_id: string | null }) =>
  core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(id)}`), { method: "PATCH", body });

export const addNote = (tenantId: string, id: string, body: string) =>
  core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(id)}/notes`), { method: "POST", body: { body } });
