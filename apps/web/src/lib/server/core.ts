import "server-only";
import { redirect } from "next/navigation";
import * as client from "openid-client";
import { oidcConfig } from "./oidc";
import { destroySession, getSession, sessionToken, updateSession, type Session } from "./session";

// Klien core-api (pola BFF): web meneruskan access token milik user, core-api memverifikasinya sendiri.
const base = () => process.env.CORE_API_URL ?? "http://127.0.0.1:18000";
const REFRESH_MARGIN_MS = 30_000;

export class CoreError extends Error {
  /** detail: pesan aman dari core-api (mis. alasan provider/webhook menolak), jika ada. */
  constructor(public status: number, public code: string, public detail?: string) {
    super(`core-api ${status} ${code}`);
  }
}

// Satu refresh per sesi pada saat bersamaan (banyak komponen bisa memanggil core() dalam satu render).
const inflight = new Map<string, Promise<Session | null>>();

async function refresh(token: string, session: Session): Promise<Session | null> {
  if (!session.refreshToken) return null;
  const running = inflight.get(token);
  if (running) return running;
  const job = (async () => {
    try {
      const t = await client.refreshTokenGrant(await oidcConfig(), session.refreshToken!);
      const next: Session = {
        ...session,
        accessToken: t.access_token,
        accessExpiresAt: Date.now() + (t.expires_in ?? 60) * 1000,
        refreshToken: t.refresh_token ?? session.refreshToken,
      };
      await updateSession(token, next);
      return next;
    } catch (error) {
      // Sesi Keycloak berakhir, dicabut, atau user dinonaktifkan: sesi COREVIA ikut berakhir.
      console.error("refresh token gagal:", error instanceof Error ? error.message : "unknown");
      await destroySession(token);
      return null;
    } finally {
      inflight.delete(token);
    }
  })();
  inflight.set(token, job);
  return job;
}

async function accessToken(force = false) {
  const [token, session] = await Promise.all([sessionToken(), getSession()]);
  if (!token || !session) redirect("/login");
  if (!force && session.accessToken && (session.accessExpiresAt ?? 0) - REFRESH_MARGIN_MS > Date.now()) return session.accessToken;
  const next = await refresh(token, session);
  if (!next?.accessToken) redirect("/login");
  return next.accessToken;
}

/** Panggil core-api sebagai user yang sedang login. 401 -> refresh sekali, lalu ke /login. */
export async function core<T>(path: string, init: { method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE"; body?: unknown; timeoutMs?: number } = {}): Promise<T> {
  const call = async (bearer: string) =>
    fetch(`${base()}${path}`, {
      method: init.method ?? "GET",
      headers: { Authorization: `Bearer ${bearer}`, ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      cache: "no-store",
      signal: AbortSignal.timeout(init.timeoutMs ?? 10_000),
    });
  let res = await call(await accessToken());
  if (res.status === 401) res = await call(await accessToken(true));
  if (res.status === 401) redirect("/login");
  if (!res.ok) {
    const body = await res.json().then((b: { error?: string; message?: string }) => b, () => ({} as { error?: string; message?: string }));
    throw new CoreError(res.status, body.error ?? "error", typeof body.message === "string" ? body.message.slice(0, 300) : undefined);
  }
  return res.json() as Promise<T>;
}

export type Me = {
  user: { id: string; username: string; is_platform_admin: boolean };
  tenants: { id: string; name: string; slug: string; role: string; can_write: boolean }[];
};
