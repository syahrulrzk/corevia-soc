import "server-only";
import { createHash, randomBytes } from "node:crypto";
import Redis from "ioredis";
import { cookies } from "next/headers";
import { env } from "./env";

const globalRedis = globalThis as unknown as { redis?: Redis };
export const redis = () => (globalRedis.redis ??= new Redis(env("REDIS_URL"), { maxRetriesPerRequest: 2 }));

export const SESSION_COOKIE = "corevia_session";
export const FLOW_COOKIE = "corevia_flow";
const IDLE_SECONDS = 30 * 60;
const MAX_SECONDS = 8 * 60 * 60;

// Token Keycloak hanya disimpan di Redis (server), tidak pernah dikirim ke browser.
export type Session = {
  userId: string; username: string; refreshToken?: string; createdAt: number;
  accessToken?: string; accessExpiresAt?: number; // epoch ms
};

export const newToken = () => randomBytes(32).toString("base64url");
// Redis hanya menyimpan hash token, bukan token yang dipegang browser.
const key = (token: string) => `corevia:sess:${createHash("sha256").update(token).digest("hex")}`;

export const cookieOptions = (maxAge: number) => ({
  httpOnly: true,
  sameSite: "lax" as const,
  secure: env("APP_URL").startsWith("https://"),
  path: "/",
  maxAge,
});

export async function createSession(data: Omit<Session, "createdAt">) {
  const token = newToken();
  await redis().set(key(token), JSON.stringify({ ...data, createdAt: Date.now() }), "EX", IDLE_SECONDS);
  return { token, maxAge: MAX_SECONDS };
}

export async function getSession(): Promise<Session | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return null;
  const raw = await redis().get(key(token));
  if (!raw) return null;
  const session = JSON.parse(raw) as Session;
  if (Date.now() - session.createdAt > MAX_SECONDS * 1000) {
    await redis().del(key(token));
    return null;
  }
  await redis().expire(key(token), IDLE_SECONDS);
  return session;
}

export const destroySession = (token: string) => redis().del(key(token));

/** Token cookie sesi saat ini (untuk memperbarui isi sesi). */
export const sessionToken = async () => (await cookies()).get(SESSION_COOKIE)?.value ?? null;

/** Ganti isi sesi tanpa mengubah masa idle maupun createdAt. Tidak membuat sesi baru. */
export async function updateSession(token: string, data: Session) {
  await redis().set(key(token), JSON.stringify(data), "KEEPTTL", "XX");
}
