"use client";

import { CircleAlert, Eye, EyeOff, Layers, ListOrdered, LoaderCircle, Network, Pencil, Plus, ShieldCheck, TriangleAlert, Users } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { loadWazuh, saveWazuh, type WazuhPayload } from "@/app/integrations/actions";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";

export type WazuhLabels = Record<
  | "title" | "editTitle" | "description" | "editDescription" | "name" | "namePlaceholder" | "indexer" | "indexerHint" | "url" | "username"
  | "password" | "keepPassword" | "show" | "hide" | "indexPattern" | "interval" | "advanced" | "advancedHint" | "caPem" | "caHint"
  | "caKeep" | "caClear" | "insecure" | "api" | "apiHint" | "apiConnect" | "apiKeep" | "apiReplace" | "apiRemove" | "mapping" | "mappingHint"
  | "mappingAll" | "mappingAllDesc" | "mappingGroup" | "mappingGroupDesc" | "mappingIds" | "mappingIdsDesc" | "group" | "groupHint" | "ids"
  | "idsPlaceholder" | "submit" | "editSubmit" | "saving" | "cancel" | "loading" | "close" | "add" | "edit" | "history" | "historyHint",
  string
> & { errors: Record<string, string>; historyOptions: [number, string][] };

const empty: WazuhPayload = {
  name: "", indexer_url: "", indexer_username: "", indexer_password: "", index_pattern: "wazuh-alerts-*", ca_pem: "", ca_mode: "keep",
  insecure_tls: false, interval_seconds: 60, mapping: "all", agent_group: "", agent_ids: "", api_mode: "keep", api_url: "", api_username: "", api_password: "", backfill_days: 7,
};

const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20 disabled:opacity-60";
const label = "mb-1.5 block text-sm font-medium";

function Field({ label: text, hint, children, className = "" }: { label: string; hint?: string; children: React.ReactNode; className?: string }) {
  return (
    <label className={`block ${className}`}>
      <span className={label}>{text}</span>
      {children}
      {hint && <span className="mt-1.5 block text-xs text-muted-foreground">{hint}</span>}
    </label>
  );
}

function Password({ value, onChange, placeholder, required, l }: { value: string; onChange: (v: string) => void; placeholder?: string; required?: boolean; l: WazuhLabels }) {
  const [shown, setShown] = useState(false);
  return (
    <span className="relative block">
      <input type={shown ? "text" : "password"} value={value} onChange={(e) => onChange(e.target.value)} required={required}
        autoComplete="new-password" maxLength={1024} placeholder={placeholder} className={`${input} pr-10`} />
      <button type="button" onClick={() => setShown(!shown)} aria-label={shown ? l.hide : l.show}
        className="absolute inset-y-0 right-0 grid w-10 place-items-center text-muted-foreground hover:text-foreground">
        {shown ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
      </button>
    </span>
  );
}

function Step({ n, title, hint, children }: { n: number; title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="grid gap-4 sm:grid-cols-[2rem_1fr]">
      <span aria-hidden="true" className="hidden size-8 place-items-center rounded-full bg-primary/12 text-sm font-semibold text-primary sm:grid">{n}</span>
      <div className="min-w-0 space-y-4">
        <div>
          <h3 className="font-semibold">{title}</h3>
          {hint && <p className="mt-0.5 text-sm text-muted-foreground">{hint}</p>}
        </div>
        {children}
      </div>
    </section>
  );
}

function Segmented<T extends string>({ value, onChange, options, name }: { value: T; onChange: (v: T) => void; options: [T, string][]; name: string }) {
  return (
    <div role="radiogroup" aria-label={name} className="inline-flex rounded-lg border bg-muted/40 p-1">
      {options.map(([v, text]) => (
        <button key={v} type="button" role="radio" aria-checked={value === v} onClick={() => onChange(v)}
          className={`rounded-md px-3 py-1.5 text-sm transition ${value === v ? "bg-card font-medium shadow-sm" : "text-muted-foreground hover:text-foreground"}`}>
          {text}
        </button>
      ))}
    </div>
  );
}

/** Tombol + modal untuk menambah (integrationId kosong) atau mengubah integrasi Wazuh. */
export function WazuhModal({ tenantId, tenantName, integrationId, labels: l, variant = "primary" }: {
  tenantId: string; tenantName: string; integrationId?: string; labels: WazuhLabels; variant?: "primary" | "icon";
}) {
  const router = useRouter();
  const formId = useId();
  const editing = !!integrationId;
  const [open, setOpen] = useState(false);
  const [v, setV] = useState<WazuhPayload>(empty);
  const [hasCA, setHasCA] = useState(false);
  const [hadAPI, setHadAPI] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  const set = <K extends keyof WazuhPayload>(k: K, val: WazuhPayload[K]) => setV((x) => ({ ...x, [k]: val }));

  async function openModal() {
    setError(null);
    setOpen(true);
    if (!editing) {
      setV({ ...empty });
      setHasCA(false);
      setHadAPI(false);
      return;
    }
    setLoading(true);
    const c = await loadWazuh(tenantId, integrationId!);
    setLoading(false);
    if (!c) {
      setError(l.errors.notfound ?? l.errors.invalid);
      return;
    }
    setHasCA(c.has_ca);
    setHadAPI(!!c.api_url);
    setV({
      ...empty, name: c.name, indexer_url: c.indexer_url, indexer_username: c.indexer_username, index_pattern: c.index_pattern,
      insecure_tls: c.insecure_tls, interval_seconds: c.interval_seconds, mapping: c.mapping, agent_group: c.agent_group ?? "",
      agent_ids: c.agent_ids.join(", "), api_mode: "keep", api_url: c.api_url ?? "", api_username: c.api_username ?? "",
      backfill_days: c.backfill_days,
    });
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const payload: WazuhPayload = { ...v, ca_mode: editing ? (v.ca_mode === "clear" ? "clear" : v.ca_pem.trim() ? "set" : "keep") : (v.ca_pem.trim() ? "set" : "keep") };
    if (!editing) payload.api_mode = v.api_mode === "set" ? "set" : "keep";
    start(async () => {
      const r = await saveWazuh(tenantId, integrationId ?? null, payload);
      if (r.ok) {
        setOpen(false);
        router.replace(`/integrations?tenant=${tenantId}&${editing ? "updated" : "created"}=1`);
        router.refresh();
      } else {
        setError(l.errors[r.error] ?? l.errors.invalid);
      }
    });
  }

  const apiActive = v.api_mode === "set" || (editing && v.api_mode === "keep" && hadAPI);
  const groupNeedsAPI = v.mapping === "group" && !apiActive;
  const mappingOptions = [
    ["all", l.mappingAll, l.mappingAllDesc, Users],
    ["group", l.mappingGroup, l.mappingGroupDesc, Layers],
    ["ids", l.mappingIds, l.mappingIdsDesc, ListOrdered],
  ] as const;

  return (
    <>
      {variant === "primary"
        ? <Button onClick={openModal}><Plus aria-hidden="true" />{l.add}</Button>
        : <Button size="sm" variant="outline" onClick={openModal}><Pencil aria-hidden="true" />{l.edit}</Button>}
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={ShieldCheck} size="xl" closeLabel={l.close}
        title={editing ? l.editTitle : l.title} description={`${tenantName} · ${editing ? l.editDescription : l.description}`}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            {error && (
              <p role="alert" className="flex min-w-0 flex-1 items-start gap-2 text-sm text-destructive">
                <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{error}
              </p>
            )}
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={() => setOpen(false)} disabled={pending}>{l.cancel}</Button>
              <Button type="submit" form={formId} size="lg" disabled={pending || loading || groupNeedsAPI} aria-busy={pending}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}
                {pending ? l.saving : editing ? l.editSubmit : l.submit}
              </Button>
            </div>
          </div>
        }>
        {loading ? (
          <p className="flex items-center gap-2 py-10 text-sm text-muted-foreground"><LoaderCircle className="size-4 animate-spin" aria-hidden="true" />{l.loading}</p>
        ) : (
          <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-8">
            <Field label={l.name}>
              <input value={v.name} onChange={(e) => set("name", e.target.value)} required minLength={2} maxLength={100}
                placeholder={l.namePlaceholder} className={input} autoFocus />
            </Field>

            <Step n={1} title={l.indexer} hint={l.indexerHint}>
              <Field label={l.url}>
                <input value={v.indexer_url} onChange={(e) => set("indexer_url", e.target.value)} required type="url" inputMode="url"
                  placeholder="https://10.0.0.5:9200" className={`${input} font-mono`} />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={l.username}>
                  <input value={v.indexer_username} onChange={(e) => set("indexer_username", e.target.value)} required maxLength={128} className={input} />
                </Field>
                <Field label={l.password} hint={editing ? l.keepPassword : undefined}>
                  <Password value={v.indexer_password} onChange={(x) => set("indexer_password", x)} required={!editing} placeholder={editing ? "••••••••" : undefined} l={l} />
                </Field>
              </div>
            </Step>

            <Step n={2} title={l.mapping} hint={l.mappingHint}>
              <div role="radiogroup" aria-label={l.mapping} className="grid gap-3 sm:grid-cols-3">
                {mappingOptions.map(([value, title, desc, Icon]) => {
                  const on = v.mapping === value;
                  return (
                    <button key={value} type="button" role="radio" aria-checked={on} onClick={() => set("mapping", value)}
                      className={`rounded-xl border p-3 text-left transition ${on ? "border-primary bg-primary/8 ring-3 ring-primary/15" : "hover:border-foreground/30 hover:bg-muted/40"}`}>
                      <Icon className={`size-5 ${on ? "text-primary" : "text-muted-foreground"}`} aria-hidden="true" />
                      <span className="mt-2 block text-sm font-medium">{title}</span>
                      <span className="mt-0.5 block text-xs text-muted-foreground">{desc}</span>
                    </button>
                  );
                })}
              </div>
              {v.mapping === "group" && (
                <Field label={l.group} hint={l.groupHint}>
                  <input value={v.agent_group} onChange={(e) => set("agent_group", e.target.value)} required pattern="[A-Za-z0-9._\-]{1,128}" className={`${input} font-mono`} />
                </Field>
              )}
              {v.mapping === "ids" && (
                <Field label={l.ids}>
                  <input value={v.agent_ids} onChange={(e) => set("agent_ids", e.target.value)} required placeholder={l.idsPlaceholder} className={`${input} font-mono`} />
                </Field>
              )}
              {groupNeedsAPI && (
                <p className="flex items-start gap-2 rounded-lg bg-(--sev-medium)/10 px-3 py-2 text-sm"><TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{l.errors["invalid:group_requires_api"]}</p>
              )}
            </Step>

            <Step n={3} title={l.api} hint={l.apiHint}>
              {editing && hadAPI ? (
                <Segmented name={l.api} value={v.api_mode} onChange={(m) => set("api_mode", m)}
                  options={[["keep", l.apiKeep], ["set", l.apiReplace], ["remove", l.apiRemove]]} />
              ) : (
                <label className="flex w-fit cursor-pointer items-center gap-3 text-sm font-medium">
                  <span className="relative inline-flex">
                    <input type="checkbox" role="switch" checked={v.api_mode === "set"} onChange={(e) => set("api_mode", e.target.checked ? "set" : "keep")} className="peer sr-only" />
                    <span className="h-6 w-11 rounded-full bg-muted-foreground/30 transition peer-checked:bg-primary peer-focus-visible:ring-3 peer-focus-visible:ring-primary/30" />
                    <span className="absolute left-0.5 top-0.5 size-5 rounded-full bg-card shadow transition peer-checked:translate-x-5" />
                  </span>
                  {l.apiConnect}
                </label>
              )}
              {v.api_mode === "set" && (
                <div className="space-y-4 rounded-xl border bg-muted/20 p-4">
                  <Field label={l.url}>
                    <input value={v.api_url} onChange={(e) => set("api_url", e.target.value)} required type="url" inputMode="url"
                      placeholder="https://10.0.0.5:55000" className={`${input} font-mono`} />
                  </Field>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field label={l.username}>
                      <input value={v.api_username} onChange={(e) => set("api_username", e.target.value)} required maxLength={128} className={input} />
                    </Field>
                    <Field label={l.password} hint={editing && hadAPI ? l.keepPassword : undefined}>
                      <Password value={v.api_password} onChange={(x) => set("api_password", x)} required={!(editing && hadAPI)} l={l} />
                    </Field>
                  </div>
                </div>
              )}
              {editing && hadAPI && v.api_mode === "keep" && <p className="text-sm text-muted-foreground"><Network className="mr-1 inline size-4" aria-hidden="true" /><span className="font-mono">{v.api_url}</span> · {v.api_username}</p>}
            </Step>

            <details className="group rounded-xl border">
              <summary className="cursor-pointer list-none px-4 py-3 text-sm font-medium marker:hidden">
                <span className="flex items-center justify-between gap-2">
                  <span>{l.advanced}<span className="ml-2 font-normal text-muted-foreground">{l.advancedHint}</span></span>
                  <span aria-hidden="true" className="text-muted-foreground transition group-open:rotate-180">▾</span>
                </span>
              </summary>
              <div className="space-y-4 border-t px-4 py-4">
                <Field label={l.history} hint={l.historyHint}>
                  <select value={v.backfill_days} onChange={(e) => set("backfill_days", Number(e.target.value))} className={input}>
                    {l.historyOptions.map(([n, text]) => <option key={n} value={n}>{text}</option>)}
                  </select>
                </Field>
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label={l.indexPattern}>
                    <input value={v.index_pattern} onChange={(e) => set("index_pattern", e.target.value)} maxLength={128} className={`${input} font-mono`} />
                  </Field>
                  <Field label={l.interval}>
                    <input type="number" min={15} max={3600} value={v.interval_seconds} onChange={(e) => set("interval_seconds", Number(e.target.value))} className={input} />
                  </Field>
                </div>
                <Field label={l.caPem} hint={l.caHint}>
                  {editing && hasCA && v.ca_mode !== "clear" && !v.ca_pem && (
                    <span className="mb-2 flex items-center justify-between gap-2 rounded-lg bg-muted/50 px-3 py-2 text-xs">
                      {l.caKeep}
                      <button type="button" onClick={() => set("ca_mode", "clear")} className="font-medium text-destructive hover:underline">{l.caClear}</button>
                    </span>
                  )}
                  <textarea value={v.ca_pem} onChange={(e) => { set("ca_pem", e.target.value); set("ca_mode", "keep"); }} rows={4} spellCheck={false}
                    placeholder="-----BEGIN CERTIFICATE-----" className={`${input} font-mono text-xs`} />
                </Field>
                <label className="flex items-start gap-3 rounded-lg border border-(--sev-medium)/40 bg-(--sev-medium)/8 px-3 py-2.5 text-sm">
                  <input type="checkbox" checked={v.insecure_tls} onChange={(e) => set("insecure_tls", e.target.checked)} className="mt-0.5 size-4" />
                  <span>{l.insecure}</span>
                </label>
              </div>
            </details>
          </form>
        )}
      </Modal>
    </>
  );
}
