"use client";

import { Check, CircleAlert, LoaderCircle, RotateCcw, Siren, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, useTransition } from "react";
import { setStatus, toIncident } from "@/app/alerts/actions";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";

/** Muat ulang data server secara berkala (worker membuat alert tiap menit). Berhenti saat tab tidak terlihat. */
export function AutoRefresh({ seconds = 60 }: { seconds?: number }) {
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => { if (document.visibilityState === "visible") router.refresh(); }, seconds * 1000);
    return () => clearInterval(timer);
  }, [router, seconds]);
  return null;
}

export function AlertActions({ tenantId, id, status, incidentId, incidentLabel }: {
  tenantId: string; id: string; status: string; incidentId: string | null; incidentLabel: string | null;
}) {
  const t = useT();
  const al = t.alerts;
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [pending, start] = useTransition();

  const run = (key: string, fn: () => Promise<{ ok: true; id?: string } | { ok: false; error: string }>) => {
    setError(null);
    setBusy(key);
    start(async () => {
      const r = await fn();
      setBusy(null);
      if (!r.ok) { setError(al.errors[r.error] ?? al.errors.invalid); return; }
      if (key === "incident" && r.id) router.push(`/incidents/${r.id}?tenant=${tenantId}`);
      else router.refresh();
    });
  };
  const icon = (key: string, Icon: typeof Check) => busy === key ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <Icon aria-hidden="true" />;

  return (
    <span className="flex flex-wrap items-center justify-end gap-1.5">
      {status === "open" && <Button size="sm" variant="outline" disabled={pending} onClick={() => run("ack", () => setStatus(tenantId, id, "acknowledged"))}>{icon("ack", Check)}{al.ack}</Button>}
      {status !== "closed" && <Button size="sm" variant="ghost" disabled={pending} onClick={() => run("close", () => setStatus(tenantId, id, "closed"))}>{icon("close", X)}{al.close}</Button>}
      {status === "closed" && <Button size="sm" variant="ghost" disabled={pending} onClick={() => run("reopen", () => setStatus(tenantId, id, "open"))}>{icon("reopen", RotateCcw)}{al.reopen}</Button>}
      {incidentId ? (
        <Link href={`/incidents/${incidentId}?tenant=${tenantId}`} className="text-xs font-medium text-primary hover:underline">{al.viewIncident(incidentLabel ?? "")}</Link>
      ) : (
        <Button size="sm" disabled={pending} onClick={() => run("incident", () => toIncident(tenantId, id))}>{icon("incident", Siren)}{busy === "incident" ? al.creating : al.incident}</Button>
      )}
      {error && <span role="alert" className="flex basis-full items-center justify-end gap-1 text-xs text-destructive"><CircleAlert className="size-3.5" aria-hidden="true" />{error}</span>}
    </span>
  );
}
