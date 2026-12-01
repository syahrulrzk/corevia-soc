import "server-only";
import { Pool, type PoolClient } from "pg";
import { env } from "./env";

// Sementara web mengakses DB langsung; dipindah ke core-api (Go) saat sudah ada.
const globalDb = globalThis as unknown as { pool?: Pool };
const pool = () => (globalDb.pool ??= new Pool({ connectionString: env("DATABASE_URL"), max: 5, statement_timeout: 5000 }));

type Context = { userId?: string; tenantId?: string; subject?: string };

/** Semua query lewat sini: konteks RLS berlaku hanya selama satu transaksi. */
export async function withContext<T>(ctx: Context, fn: (db: PoolClient) => Promise<T>) {
  const db = await pool().connect();
  try {
    await db.query("BEGIN");
    await db.query(
      "SELECT set_config('app.user_id', $1, true), set_config('app.tenant_id', $2, true), set_config('app.subject', $3, true)",
      [ctx.userId ?? "", ctx.tenantId ?? "", ctx.subject ?? ""],
    );
    const result = await fn(db);
    await db.query("COMMIT");
    return result;
  } catch (error) {
    await db.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    db.release();
  }
}

export const audit = (userId: string, action: string) =>
  withContext({ userId }, (db) => db.query("INSERT INTO audit_log (actor_user_id, action) VALUES ($1, $2)", [userId, action]));
