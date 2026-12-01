"use client";

import { CircleAlert, LoaderCircle, Plus, Radar, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { addIOCs, removeIOC, toggleIOC } from "@/app/threat-intel/actions";
import { severities, severityMeta } from "@/components/dashboard/types";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";

const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20";
const EXPIRY = [0, 7, 30, 90, 365];

function ErrorText({ text }: { text: string | null }) {
  if (!text) return null;
  return <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{text}</p>;
}

export function AddIOCs({ tenantId }: { tenantId: string }) {
  const ti = useT().threatIntel;
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [severity, setSeverity] = useState("high");
  const [description, setDescription] = useState("");
  const [expiresDays, setExpiresDays] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ added: number; duplicates: number; invalid: string[]; invalidCount: number } | null>(null);
  const [pending, start] = useTransition();

  function reset() {
    setText(""); setSeverity("high"); setDescription(""); setExpiresDays(0); setError(null); setResult(null);
  }
  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await addIOCs(tenantId, { text, severity, description, expiresDays });
      if (r.ok) {
        setResult(r);
        router.refresh();
      } else setError(ti.errors[r.error] ?? ti.errors.invalid);
    });
  }
  const close = () => { if (!pending) setOpen(false); };

  return (
    <>
      <Button onClick={() => { reset(); setOpen(true); }}><Plus aria-hidden="true" />{ti.add}</Button>
      <Modal open={open} onClose={close} icon={Radar} size="lg" title={ti.addTitle} description={ti.addDesc} closeLabel={ti.close}
        footer={result ? (
          <div className="flex justify-end"><Button size="lg" onClick={close}>{ti.done}</Button></div>
        ) : (
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={close} disabled={pending}>{ti.cancel}</Button>
              <Button type="submit" form={formId} size="lg" disabled={pending || !text.trim()} aria-busy={pending}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? ti.saving : ti.submit}
              </Button>
            </div>
          </div>
        )}>
        {result ? (
          <div role="status" className="space-y-3 text-sm">
            <p>{ti.result(result.added, result.duplicates, result.invalidCount)}</p>
            {result.invalid.length > 0 && (
              <div>
                <p className="mb-1 text-muted-foreground">{ti.rejected}</p>
                <ul className="max-h-40 overflow-y-auto rounded-lg border bg-muted/40 p-2 font-mono text-xs">
                  {result.invalid.map((v, i) => <li key={`${i}-${v}`} className="truncate">{v}</li>)}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-5">
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">{ti.values}</span>
              <textarea value={text} onChange={(e) => setText(e.target.value)} required rows={8} maxLength={200_000} autoFocus spellCheck={false}
                placeholder={ti.valuesPlaceholder} className={`${input} font-mono`} />
            </label>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1.5 block text-sm font-medium">{ti.severity}</span>
                <select value={severity} onChange={(e) => setSeverity(e.target.value)} className={input}>
                  {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
                </select>
              </label>
              <label className="block">
                <span className="mb-1.5 block text-sm font-medium">{ti.expiresIn}</span>
                <select value={expiresDays} onChange={(e) => setExpiresDays(Number(e.target.value))} className={input}>
                  {EXPIRY.map((d) => <option key={d} value={d}>{d === 0 ? ti.never : ti.days(d)}</option>)}
                </select>
              </label>
            </div>
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">{ti.description}</span>
              <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} placeholder={ti.descPlaceholder} className={input} />
            </label>
          </form>
        )}
      </Modal>
    </>
  );
}

export function IOCToggle({ tenantId, id, value, enabled }: { tenantId: string; id: string; value: string; enabled: boolean }) {
  const ti = useT().threatIntel;
  const router = useRouter();
  const [on, setOn] = useState(enabled);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" role="switch" aria-checked={on} aria-label={ti.toggle(value)} disabled={pending} aria-busy={pending}
        className={`relative h-5 w-9 rounded-full transition ${on ? "bg-primary" : "bg-muted-foreground/30"} disabled:opacity-60`}
        onClick={() => {
          const next = !on;
          setOn(next);
          setError(null);
          start(async () => {
            const r = await toggleIOC(tenantId, id, next);
            if (r.ok) router.refresh();
            else { setOn(!next); setError(ti.errors[r.error] ?? ti.errors.invalid); }
          });
        }}>
        <span className={`absolute top-0.5 size-4 rounded-full bg-white shadow transition-all ${on ? "left-4.5" : "left-0.5"}`} />
      </button>
      {error && <span role="alert" className="text-xs text-destructive">{error}</span>}
    </span>
  );
}

export function IOCDelete({ tenantId, id, value }: { tenantId: string; id: string; value: string }) {
  const ti = useT().threatIntel;
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <>
      <Button size="icon-sm" variant="ghost" aria-label={`${ti.remove}: ${value}`} title={ti.remove} onClick={() => { setError(null); setOpen(true); }}>
        <Trash2 aria-hidden="true" />
      </Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={Trash2} size="md" title={ti.removeTitle} closeLabel={ti.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={() => setOpen(false)} disabled={pending}>{ti.cancel}</Button>
              <Button size="lg" variant="destructive" disabled={pending} aria-busy={pending} onClick={() => start(async () => {
                const r = await removeIOC(tenantId, id);
                if (r.ok) { setOpen(false); router.refresh(); } else setError(ti.errors[r.error] ?? ti.errors.invalid);
              })}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? ti.removing : ti.remove}
              </Button>
            </div>
          </div>
        }>
        <p className="text-sm">{ti.removeBody(value)}</p>
      </Modal>
    </>
  );
}
