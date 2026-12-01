"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireTenant } from "@/lib/server/access";
import { CoreError } from "@/lib/server/core";
import * as api from "@/lib/server/detection";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
type Fail = { ok: false; error: string };

function failure(e: unknown): Fail {
  unstable_rethrow(e);
  if (e instanceof CoreError) {
    if (e.status === 403) return { ok: false, error: "forbidden" };
    if (e.status === 404) return { ok: false, error: "notfound" };
    if (e.status === 409) return { ok: false, error: "conflict" };
    return { ok: false, error: e.code === "search_failed" ? "search_failed" : "invalid" };
  }
  throw e;
}

async function visible(tenantId: string) {
  if (!UUID.test(tenantId)) return false;
  const { tenants } = await requireTenant(tenantId);
  return tenants.some((t) => t.id === tenantId);
}

export async function setStatus(tenantId: string, id: string, status: string): Promise<{ ok: true } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id) || !["open", "acknowledged", "closed"].includes(status)) return { ok: false, error: "invalid" };
  try {
    await api.setAlertStatus(tenantId, id, status);
    revalidatePath("/alerts");
    return { ok: true };
  } catch (e) {
    return failure(e);
  }
}

export async function toIncident(tenantId: string, id: string): Promise<{ ok: true; id: string } | Fail> {
  if (!(await visible(tenantId)) || !UUID.test(id)) return { ok: false, error: "invalid" };
  try {
    const r = await api.alertIncident(tenantId, id);
    revalidatePath("/alerts");
    revalidatePath("/incidents");
    return { ok: true, id: r.id };
  } catch (e) {
    return failure(e);
  }
}
