import "server-only";
import { core } from "./core";

// Anggota tenant lewat core-api. Izin dan audit ditegakkan PostgreSQL (migrasi 014).

export type Member = { id: string; username: string; role: string; is_platform_admin: boolean };
const path = (tenantId: string, rest = "") => `/v1/tenants/${encodeURIComponent(tenantId)}/members${rest}`;

export const listMembers = (tenantId: string) =>
  core<{ members: Member[]; can_manage: boolean; can_invite: boolean }>(path(tenantId));

export const inviteMember = (tenantId: string, email: string, role: string) =>
  core<{ user_id: string; status: "added" | "linked" | "created"; temporary_password?: string }>(path(tenantId), { method: "POST", body: { email, role } });

export const setMemberRole = (tenantId: string, userId: string, role: string) =>
  core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(userId)}`), { method: "PATCH", body: { role } });

export const removeMember = (tenantId: string, userId: string) =>
  core<{ ok: boolean }>(path(tenantId, `/${encodeURIComponent(userId)}`), { method: "DELETE" });
