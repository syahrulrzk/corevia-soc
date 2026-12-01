"use server";

import { redirect, unstable_rethrow } from "next/navigation";
import { severities } from "@/components/dashboard/types";
import { statuses } from "@/lib/incidents";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/incidents";

// Validasi di sini hanya untuk pesan cepat. Izin, validasi akhir, dan audit ada di core-api + PostgreSQL.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EVENT = /^[0-9a-f]{64}$/;

const field = (fd: FormData, key: string) => {
  const v = fd.get(key);
  return typeof v === "string" ? v.trim() : "";
};

/** Tenant harus persis salah satu yang diizinkan, bukan fallback. */
async function context(fd: FormData) {
  const tenantId = field(fd, "tenant");
  if (!UUID.test(tenantId)) redirect("/incidents?error=invalid");
  const { tenants } = await requireTenant(tenantId);
  if (!tenants.some((t) => t.id === tenantId)) redirect("/incidents?error=forbidden");
  return tenantId;
}

/** Penolakan core-api jadi kode pesan; error lain dilempar ulang. */
function errorCode(e: unknown) {
  unstable_rethrow(e); // redirect ke /login dari core() tidak boleh tertelan
  if (e instanceof CoreError) {
    if (e.status === 403) return "forbidden";
    if (e.status === 404) return "notfound";
    if (e.status === 400 || e.status === 409) return "invalid";
  }
  throw e;
}

export async function createIncident(fd: FormData) {
  const tenantId = await context(fd);
  const title = field(fd, "title");
  const description = field(fd, "description");
  const severity = field(fd, "severity");
  const eventId = field(fd, "event");
  const back = `/incidents/new?tenant=${tenantId}${EVENT.test(eventId) ? `&event=${eventId}` : ""}`;
  if (title.length < 3 || title.length > 200 || description.length > 5000 || !(severities as readonly string[]).includes(severity)
    || (eventId && !EVENT.test(eventId))) redirect(`${back}&error=invalid`);

  let result: { id: string } | string;
  try {
    result = await api.createIncident(tenantId, { title, description, severity, ...(eventId ? { event_id: eventId } : {}) });
  } catch (e) {
    result = errorCode(e);
  }
  if (typeof result === "string") redirect(`${back}&error=${result}`);
  redirect(`/incidents/${result.id}?tenant=${tenantId}`);
}

export async function updateIncident(fd: FormData) {
  const tenantId = await context(fd);
  const id = field(fd, "id");
  const status = field(fd, "status");
  const severity = field(fd, "severity");
  const assignee = field(fd, "assignee");
  const page = `/incidents/${UUID.test(id) ? id : ""}?tenant=${tenantId}`;
  if (!UUID.test(id) || !(statuses as readonly string[]).includes(status) || !(severities as readonly string[]).includes(severity)
    || (assignee && !UUID.test(assignee))) redirect(`${page}&error=invalid`);

  let error: string | null = null;
  try {
    await api.updateIncident(tenantId, id, { status, severity, assignee_id: assignee || null });
  } catch (e) {
    error = errorCode(e);
  }
  redirect(error ? `${page}&error=${error}` : page);
}

export async function addNote(fd: FormData) {
  const tenantId = await context(fd);
  const id = field(fd, "id");
  const body = field(fd, "body");
  const page = `/incidents/${UUID.test(id) ? id : ""}?tenant=${tenantId}`;
  if (!UUID.test(id) || body.length < 1 || body.length > 5000) redirect(`${page}&error=invalid`);

  let error: string | null = null;
  try {
    await api.addNote(tenantId, id, body);
  } catch (e) {
    error = errorCode(e);
  }
  redirect(error ? `${page}&error=${error}` : page);
}
