"use server";

import { revalidatePath } from "next/cache";
import { redirect, unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/integrations";

// Action dipanggil dari modal: hasil dikembalikan (bukan redirect) supaya modal tetap terbuka dan isian
// tidak hilang saat ada error. Izin, validasi akhir, enkripsi, dan audit ada di core-api + PostgreSQL.

export type Result = { ok: true } | { ok: false; error: string };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

async function allowed(tenantId: unknown): Promise<string | null> {
  if (typeof tenantId !== "string" || !UUID.test(tenantId)) return null;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId) ? tenantId : null;
}

function failure(e: unknown): Result {
  unstable_rethrow(e); // redirect ke /login tidak boleh tertelan
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: "conflict" };
    return { ok: false, error: e.code };
  }
  console.error("integrasi:", e instanceof Error ? e.message : "unknown");
  return { ok: false, error: "failed" };
}

const str = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");

export type WazuhPayload = {
  name: string; indexer_url: string; indexer_username: string; indexer_password: string; index_pattern: string;
  ca_pem: string; ca_mode: "keep" | "set" | "clear"; insecure_tls: boolean; interval_seconds: number;
  mapping: "all" | "group" | "ids"; agent_group: string; agent_ids: string;
  api_mode: "keep" | "set" | "remove"; api_url: string; api_username: string; api_password: string; backfill_days: number;
};

function body(p: WazuhPayload) {
  return {
    name: str(p.name, 100), indexer_url: str(p.indexer_url, 300), indexer_username: str(p.indexer_username, 128),
    indexer_password: typeof p.indexer_password === "string" ? p.indexer_password.slice(0, 1024) : "",
    index_pattern: str(p.index_pattern, 128) || "wazuh-alerts-*", ca_pem: str(p.ca_pem, 65536), insecure_tls: p.insecure_tls === true,
    interval_seconds: Number(p.interval_seconds) || 60, mapping: p.mapping, agent_group: str(p.agent_group, 128),
    agent_ids: str(p.agent_ids, 60000).split(/[\s,]+/).filter(Boolean),
    api_url: p.api_mode === "set" ? str(p.api_url, 300) : "", api_username: p.api_mode === "set" ? str(p.api_username, 128) : "",
    api_password: p.api_mode === "set" && typeof p.api_password === "string" ? p.api_password.slice(0, 1024) : "",
    backfill_days: [0, 1, 7, 30, 90].includes(Number(p.backfill_days)) ? Number(p.backfill_days) : 7,
  };
}

/** Buat (id kosong) atau ubah integrasi Wazuh. */
export async function saveWazuh(tenant: string, id: string | null, payload: WazuhPayload): Promise<Result> {
  const tenantId = await allowed(tenant);
  if (!tenantId || (id !== null && !UUID.test(id))) return { ok: false, error: "invalid" };
  try {
    if (id === null) await api.createWazuh(tenantId, body(payload));
    else await api.updateWazuh(tenantId, id, { ...body(payload), ca_mode: payload.ca_mode, api_mode: payload.api_mode });
  } catch (e) {
    return failure(e);
  }
  revalidatePath("/integrations");
  return { ok: true };
}

/** Konfigurasi untuk modal ubah (tanpa password). */
export async function loadWazuh(tenant: string, id: string) {
  const tenantId = await allowed(tenant);
  if (!tenantId || !UUID.test(id)) return null;
  try {
    return (await api.getWazuh(tenantId, id)).config;
  } catch (e) {
    unstable_rethrow(e);
    return null;
  }
}

export async function removeIntegration(tenant: string, id: string, confirm: string): Promise<Result> {
  const tenantId = await allowed(tenant);
  if (!tenantId || !UUID.test(id)) return { ok: false, error: "invalid" };
  try {
    await api.deleteIntegration(tenantId, id, confirm);
  } catch (e) {
    return failure(e);
  }
  revalidatePath("/integrations");
  return { ok: true };
}

const field = (fd: FormData, key: string) => {
  const v = fd.get(key);
  return typeof v === "string" ? v.trim() : "";
};

export async function toggleIntegration(fd: FormData) {
  const tenantId = await allowed(field(fd, "tenant"));
  const id = field(fd, "id");
  if (!tenantId || !UUID.test(id)) redirect("/integrations?error=invalid");
  let error: string | null = null;
  try {
    await api.setEnabled(tenantId, id, field(fd, "enabled") === "true");
  } catch (e) {
    const r = failure(e);
    error = r.ok ? null : r.error;
  }
  redirect(`/integrations?tenant=${tenantId}${error ? `&error=${encodeURIComponent(error)}` : ""}#integration-${id}`);
}

export async function testConnection(fd: FormData) {
  const tenantId = await allowed(field(fd, "tenant"));
  const id = field(fd, "id");
  if (!tenantId || !UUID.test(id)) redirect("/integrations?error=invalid");
  let error: string | null = null;
  try {
    await api.requestTest(tenantId, id);
  } catch (e) {
    const r = failure(e);
    error = r.ok ? null : r.error;
  }
  redirect(`/integrations?tenant=${tenantId}&${error ? `error=${encodeURIComponent(error)}` : "tested=1"}#integration-${id}`);
}
