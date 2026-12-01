"use client";

import { LoaderCircle } from "lucide-react";
import { useState } from "react";
import { useFormStatus } from "react-dom";
import { setRetention } from "@/app/settings/tenants/actions";
import { Button } from "@/components/ui/button";
import { retentionOptions } from "@/lib/retention";

type Labels = { change: string; save: string; saving: string; cancel: string; hint: string; confirm: string; days: string[] };

function Submit({ label, pending: pendingLabel, disabled }: { label: string; pending: string; disabled: boolean }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" size="sm" disabled={disabled || pending} aria-busy={pending}>
      {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}
      {pending ? pendingLabel : label}
    </Button>
  );
}

export function RetentionForm({ tenantId, slug, current, labels }: { tenantId: string; slug: string; current: number; labels: Labels }) {
  const [open, setOpen] = useState(false);
  const [days, setDays] = useState(current);
  const [confirm, setConfirm] = useState("");
  const shorter = days < current;

  if (!open) {
    return <button type="button" className="text-sm text-link hover:underline" onClick={() => setOpen(true)}>{labels.change}</button>;
  }
  return (
    <form action={setRetention} className="mt-3 grid gap-3 rounded-xl border bg-muted/40 p-3">
      <input type="hidden" name="tenant" value={tenantId} />
      <select name="days" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label={labels.change}
        className="h-8 rounded-lg border bg-background px-2 text-sm">
        {retentionOptions.map((n, i) => <option key={n} value={n}>{labels.days[i]}</option>)}
      </select>
      <p className="text-xs text-muted-foreground">{labels.hint}</p>
      {shorter && (
        <label className="grid gap-1.5 text-xs">
          <span className="text-destructive">{labels.confirm}</span>
          <input name="confirm" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" spellCheck={false}
            className="h-8 rounded-lg border bg-background px-2 font-mono text-sm" />
        </label>
      )}
      <div className="flex gap-2">
        <Submit label={labels.save} pending={labels.saving} disabled={days === current || (shorter && confirm !== slug)} />
        <Button type="button" size="sm" variant="ghost" onClick={() => { setOpen(false); setDays(current); setConfirm(""); }}>{labels.cancel}</Button>
      </div>
    </form>
  );
}
