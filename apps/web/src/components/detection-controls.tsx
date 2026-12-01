"use client";

import { BellPlus, CircleAlert, FlaskConical, LoaderCircle, Pencil, Plus, Send, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { removeChannel, removeRule, saveChannel, saveRule, testChannel, testRule } from "@/app/detections/actions";
import { severities, severityMeta } from "@/components/dashboard/types";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";
import type { Channel, Rule, RuleFilters, Template } from "@/lib/server/detection";

const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20";
const GROUPS = ["", "source_ip", "destination_ip", "hostname", "source_name", "event_category", "mitre_tactic"];

function ErrorText({ text }: { text: string | null }) {
  if (!text) return null;
  return <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{text}</p>;
}

function Field({ label, hint, children, className = "" }: { label: string; hint?: string; children: React.ReactNode; className?: string }) {
  return (
    <label className={`block ${className}`}>
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted-foreground">{hint}</span>}
    </label>
  );
}

/** Tambah aturan dari template dengan satu klik. */
export function TemplateButton({ tenantId, template, added }: { tenantId: string; template: Template; added: boolean }) {
  const dt = useT().detections;
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <div className="rounded-xl border p-3">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium">{template.name}</p>
          <p className="mt-0.5 text-xs text-muted-foreground">{template.description}</p>
        </div>
        <Button size="sm" variant={added ? "ghost" : "outline"} disabled={added || pending} aria-busy={pending}
          onClick={() => start(async () => {
            setError(null);
            const r = await saveRule(tenantId, { template: template.id });
            if (r.ok) router.refresh(); else setError(dt.errors[r.error] ?? dt.errors.invalid);
          })}>
          {pending ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : added ? null : <Plus aria-hidden="true" />}{added ? dt.added : ""}
        </Button>
      </div>
      {error && <p role="alert" className="mt-1 text-xs text-destructive">{error}</p>}
    </div>
  );
}

type Draft = {
  id?: string; name: string; description: string; kind: "threshold" | "ioc"; severity: string; enabled: boolean; filters: RuleFilters;
  group_by: string; threshold: number; window_minutes: number; suppress_minutes: number; mitre: string;
};

const emptyDraft: Draft = { name: "", description: "", kind: "threshold", severity: "high", enabled: true, filters: {}, group_by: "source_ip",
  threshold: 10, window_minutes: 5, suppress_minutes: 60, mitre: "" };

const toDraft = (r: Rule): Draft => ({ id: r.id, name: r.name, description: r.description, kind: r.kind, severity: r.severity, enabled: r.enabled,
  filters: r.filters ?? {}, group_by: r.group_by ?? "", threshold: r.threshold, window_minutes: r.window_minutes, suppress_minutes: r.suppress_minutes,
  mitre: r.mitre.join(", ") });

const toInput = (d: Draft) => ({ ...d, mitre: d.mitre.split(",").map((m) => m.trim()).filter(Boolean) });

/** Buat aturan kustom (rule undefined) atau ubah aturan yang ada. */
export function RuleEditor({ tenantId, rule }: { tenantId: string; rule?: Rule }) {
  const t = useT();
  const dt = t.detections;
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [d, setD] = useState<Draft>(rule ? toDraft(rule) : emptyDraft);
  const [error, setError] = useState<string | null>(null);
  const [test, setTest] = useState<{ title: string; severity: string }[] | null>(null);
  const [saving, startSave] = useTransition();
  const [testing, startTest] = useTransition();
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => { setD((x) => ({ ...x, [k]: v })); setTest(null); };
  const setF = (k: keyof RuleFilters, v: string) => { setD((x) => ({ ...x, filters: { ...x.filters, [k]: v } })); setTest(null); };
  const ioc = d.kind === "ioc";

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    startSave(async () => {
      const r = await saveRule(tenantId, toInput(d));
      if (r.ok) { setOpen(false); router.refresh(); } else setError(dt.errors[r.error] ?? dt.errors.invalid);
    });
  }
  function runTest() {
    setError(null);
    startTest(async () => {
      const r = await testRule(tenantId, toInput(d));
      if (r.ok) setTest(r.findings); else setError(dt.errors[r.error] ?? dt.errors.invalid);
    });
  }

  return (
    <>
      {rule
        ? <Button size="icon-sm" variant="ghost" title={dt.edit} aria-label={`${dt.edit}: ${rule.name}`} onClick={() => { setD(toDraft(rule)); setError(null); setTest(null); setOpen(true); }}><Pencil aria-hidden="true" /></Button>
        : <Button variant="outline" onClick={() => { setD(emptyDraft); setError(null); setTest(null); setOpen(true); }}><Plus aria-hidden="true" />{dt.custom}</Button>}
      <Modal open={open} onClose={() => !saving && setOpen(false)} icon={FlaskConical} size="xl" title={rule ? rule.name : dt.custom} closeLabel={t.common.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="outline" size="lg" onClick={runTest} disabled={testing || saving} aria-busy={testing}>
                {testing ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <FlaskConical aria-hidden="true" />}{testing ? dt.testing : dt.test}
              </Button>
              <Button type="submit" form={formId} size="lg" disabled={saving} aria-busy={saving}>
                {saving && <LoaderCircle className="animate-spin" aria-hidden="true" />}{saving ? dt.saving : dt.save}
              </Button>
            </div>
          </div>
        }>
        <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-[1fr_180px]">
            <Field label={dt.name}><input value={d.name} onChange={(e) => set("name", e.target.value)} required minLength={3} maxLength={120} className={input} /></Field>
            <Field label={dt.severity}>
              <select value={d.severity} onChange={(e) => set("severity", e.target.value)} className={input}>
                {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
              </select>
            </Field>
          </div>
          <Field label={dt.description}><input value={d.description} onChange={(e) => set("description", e.target.value)} maxLength={1000} className={input} /></Field>
          {!ioc && (
            <fieldset className="space-y-4 rounded-xl border p-4">
              <Field label={dt.query} hint={dt.queryHint}>
                <input value={d.filters.q ?? ""} onChange={(e) => setF("q", e.target.value)} maxLength={300} placeholder={'"failed password" OR "invalid user"'} className={`${input} font-mono`} />
              </Field>
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label={dt.filterSeverity}>
                  <select value={d.filters.severity ?? ""} onChange={(e) => setF("severity", e.target.value)} className={input}>
                    <option value="">{dt.anySeverity}</option>
                    {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
                  </select>
                </Field>
                <Field label={dt.source}><input value={d.filters.source ?? ""} onChange={(e) => setF("source", e.target.value)} maxLength={300} className={input} /></Field>
                <Field label={dt.host}><input value={d.filters.host ?? ""} onChange={(e) => setF("host", e.target.value)} maxLength={300} className={input} /></Field>
                <Field label={dt.ip}><input value={d.filters.ip ?? ""} onChange={(e) => setF("ip", e.target.value)} maxLength={64} className={`${input} font-mono`} /></Field>
                <Field label={dt.category}><input value={d.filters.category ?? ""} onChange={(e) => setF("category", e.target.value)} maxLength={300} className={input} /></Field>
                <Field label={dt.tactic}><input value={d.filters.tactic ?? ""} onChange={(e) => setF("tactic", e.target.value)} maxLength={300} placeholder="Credential Access" className={input} /></Field>
              </div>
            </fieldset>
          )}
          <div className="grid gap-4 sm:grid-cols-4">
            {!ioc && (
              <>
                <Field label={dt.groupBy}>
                  <select value={d.group_by} onChange={(e) => set("group_by", e.target.value)} className={input}>
                    {GROUPS.map((g) => <option key={g} value={g}>{g ? dt.groups[g] : dt.noGroup}</option>)}
                  </select>
                </Field>
                <Field label={dt.threshold}><input type="number" min={1} max={100000} value={d.threshold} onChange={(e) => set("threshold", Number(e.target.value))} className={input} /></Field>
              </>
            )}
            <Field label={dt.window}><input type="number" min={1} max={1440} value={d.window_minutes} onChange={(e) => set("window_minutes", Number(e.target.value))} className={input} /></Field>
            <Field label={dt.suppress}><input type="number" min={5} max={10080} value={d.suppress_minutes} onChange={(e) => set("suppress_minutes", Number(e.target.value))} className={input} /></Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-[1fr_auto] sm:items-end">
            <Field label={dt.mitre}><input value={d.mitre} onChange={(e) => set("mitre", e.target.value)} maxLength={200} placeholder="T1110, TA0006" className={`${input} font-mono`} /></Field>
            <label className="flex items-center gap-2 pb-2 text-sm font-medium">
              <input type="checkbox" checked={d.enabled} onChange={(e) => set("enabled", e.target.checked)} className="size-4 accent-(--primary)" />{dt.enabled}
            </label>
          </div>
          {test && (
            <div role="status" className="rounded-xl border bg-muted/30 p-3 text-sm">
              {test.length === 0 ? dt.testNone : (
                <>
                  <p className="mb-1.5 font-medium">{dt.testHits(test.length)}</p>
                  <ul className="space-y-1">{test.map((f, i) => <li key={i} className="text-xs"><span className="font-medium uppercase">[{f.severity}]</span> {f.title}</li>)}</ul>
                </>
              )}
            </div>
          )}
        </form>
      </Modal>
    </>
  );
}

export function RuleToggle({ tenantId, rule }: { tenantId: string; rule: Rule }) {
  const dt = useT().detections;
  const router = useRouter();
  const [on, setOn] = useState(rule.enabled);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" role="switch" aria-checked={on} aria-label={`${dt.enabled}: ${rule.name}`} disabled={pending}
        className={`relative h-5 w-9 rounded-full transition ${on ? "bg-primary" : "bg-muted-foreground/30"} disabled:opacity-60`}
        onClick={() => {
          const next = !on;
          setOn(next);
          setError(null);
          start(async () => {
            const r = await saveRule(tenantId, toInput({ ...toDraft(rule), enabled: next }));
            if (r.ok) router.refresh(); else { setOn(!next); setError(dt.errors[r.error] ?? dt.errors.invalid); }
          });
        }}>
        <span className={`absolute top-0.5 size-4 rounded-full bg-white shadow transition-all ${on ? "left-4.5" : "left-0.5"}`} />
      </button>
      {error && <span role="alert" className="text-xs text-destructive">{error}</span>}
    </span>
  );
}

/** Hapus dengan konfirmasi sederhana (aturan atau channel). */
export function DeleteButton({ tenantId, id, kind, name }: { tenantId: string; id: string; kind: "rule" | "channel"; name: string }) {
  const t = useT();
  const dt = t.detections;
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <>
      <Button size="icon-sm" variant="ghost" title={dt.remove} aria-label={`${dt.remove}: ${name}`} onClick={() => { setError(null); setOpen(true); }}><Trash2 aria-hidden="true" /></Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={Trash2} size="md" closeLabel={t.common.close}
        title={kind === "rule" ? dt.removeTitle : dt.channelRemoveTitle}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button variant="ghost" size="lg" onClick={() => setOpen(false)} disabled={pending}>{dt.cancel}</Button>
              <Button variant="destructive" size="lg" disabled={pending} aria-busy={pending} onClick={() => start(async () => {
                const r = await (kind === "rule" ? removeRule(tenantId, id) : removeChannel(tenantId, id));
                if (r.ok) { setOpen(false); router.refresh(); } else setError(dt.errors[r.error] ?? dt.errors.invalid);
              })}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{dt.remove}
              </Button>
            </div>
          </div>
        }>
        <p className="text-sm">{kind === "rule" ? dt.removeBody(name) : dt.channelRemoveBody(name)}</p>
      </Modal>
    </>
  );
}

export function ChannelEditor({ tenantId, channel }: { tenantId: string; channel?: Channel }) {
  const t = useT();
  const dt = t.detections;
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(channel?.name ?? "");
  const [kind, setKind] = useState<string>(channel?.kind ?? "telegram");
  const [target, setTarget] = useState(channel?.target ?? "");
  const [secretValue, setSecret] = useState("");
  const [minSeverity, setMin] = useState<string>(channel?.min_severity ?? "high");
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  const reset = () => {
    setName(channel?.name ?? ""); setKind(channel?.kind ?? "telegram"); setTarget(channel?.target ?? ""); setSecret("");
    setMin(channel?.min_severity ?? "high"); setEnabled(channel?.enabled ?? true); setError(null);
  };
  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await saveChannel(tenantId, { id: channel?.id, name, kind, target, secret: secretValue, min_severity: minSeverity, enabled });
      if (r.ok) { setOpen(false); router.refresh(); } else setError(dt.errors[r.error] ?? dt.errors.invalid);
    });
  }
  const tg = kind === "telegram";
  return (
    <>
      {channel
        ? <Button size="icon-sm" variant="ghost" title={dt.edit} aria-label={`${dt.edit}: ${channel.name}`} onClick={() => { reset(); setOpen(true); }}><Pencil aria-hidden="true" /></Button>
        : <Button variant="outline" onClick={() => { reset(); setOpen(true); }}><BellPlus aria-hidden="true" />{dt.addChannel}</Button>}
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={BellPlus} size="md" title={channel ? channel.name : dt.addChannel} closeLabel={t.common.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <Button type="submit" form={formId} size="lg" className="ml-auto" disabled={pending} aria-busy={pending}>
              {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? dt.saving : dt.save}
            </Button>
          </div>
        }>
        <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-4">
          {!channel && (
            <div className="grid grid-cols-2 gap-2">
              {["telegram", "webhook"].map((k) => (
                <label key={k} className={`flex cursor-pointer items-center gap-2 rounded-lg border p-3 text-sm ${kind === k ? "border-primary bg-primary/5" : ""}`}>
                  <input type="radio" name="kind" checked={kind === k} onChange={() => setKind(k)} className="accent-(--primary)" />{dt.kindsChannel[k]}
                </label>
              ))}
            </div>
          )}
          <Field label={dt.name}><input value={name} onChange={(e) => setName(e.target.value)} required minLength={2} maxLength={100} className={input} /></Field>
          <Field label={tg ? dt.chatId : dt.webhookUrl} hint={tg ? dt.chatHint : dt.webhookHint}>
            <input value={target} onChange={(e) => setTarget(e.target.value)} required maxLength={500} spellCheck={false} className={`${input} font-mono`}
              placeholder={tg ? "-1001234567890" : "https://hooks.slack.com/services/…"} />
          </Field>
          <Field label={tg ? dt.botToken : dt.webhookSecret} hint={channel ? dt.secretKeep : tg ? dt.botTokenHint : dt.webhookSecretHint}>
            <input type="password" value={secretValue} onChange={(e) => setSecret(e.target.value)} maxLength={200} autoComplete="new-password" spellCheck={false}
              required={tg && !channel} className={`${input} font-mono`} />
          </Field>
          <div className="grid grid-cols-[1fr_auto] items-end gap-4">
            <Field label={dt.minSeverity}>
              <select value={minSeverity} onChange={(e) => setMin(e.target.value)} className={input}>
                {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}+</option>)}
              </select>
            </Field>
            <label className="flex items-center gap-2 pb-2 text-sm font-medium">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="size-4 accent-(--primary)" />{dt.enabled}
            </label>
          </div>
        </form>
      </Modal>
    </>
  );
}

export function ChannelTest({ tenantId, id }: { tenantId: string; id: string }) {
  const dt = useT().detections;
  const router = useRouter();
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [pending, start] = useTransition();
  return (
    <span className="inline-flex items-center gap-2">
      <Button size="sm" variant="outline" disabled={pending} aria-busy={pending} onClick={() => start(async () => {
        setMsg(null);
        const r = await testChannel(tenantId, id);
        if (r.ok) { setMsg({ ok: true, text: dt.sent }); router.refresh(); }
        else setMsg({ ok: false, text: [dt.errors[r.error] ?? dt.errors.invalid, r.message].filter(Boolean).join(" ") });
      })}>
        {pending ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <Send aria-hidden="true" />}{dt.sendTest}
      </Button>
      {msg && <span role="status" className={`text-xs ${msg.ok ? "text-(--sev-low)" : "text-destructive"}`}>{msg.text}</span>}
    </span>
  );
}
