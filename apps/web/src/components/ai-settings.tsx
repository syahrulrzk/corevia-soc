"use client";

import { CircleAlert, LoaderCircle, ScanSearch, Settings2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { detectModels, saveSettings } from "@/app/ai/actions";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";
import type { AISettings } from "@/lib/server/ai";

const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20";

export function AISettingsButton({ tenantId, providers, current }: { tenantId: string; providers: string[]; current: AISettings | null }) {
  const t = useT();
  const a = t.ai;
  const router = useRouter();
  const formId = useId();
  const listId = useId();
  const [open, setOpen] = useState(false);
  const [enabled, setEnabled] = useState(current?.enabled ?? true);
  const [provider, setProvider] = useState(current?.provider ?? "anthropic");
  const [baseUrl, setBaseUrl] = useState(current?.base_url ?? "");
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState(current?.model ?? "");
  const [limit, setLimit] = useState(current?.daily_limit ?? 50);
  const [models, setModels] = useState<{ id: string; name: string }[]>([]);
  const [recommended, setRecommended] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [detecting, startDetect] = useTransition();
  const [saving, startSave] = useTransition();

  const keyStored = !!current?.key_hint && current.provider === provider;
  const selfHosted = provider === "openai_compatible";

  function reset() {
    setEnabled(current?.enabled ?? true); setProvider(current?.provider ?? "anthropic"); setBaseUrl(current?.base_url ?? "");
    setApiKey(""); setModel(current?.model ?? ""); setLimit(current?.daily_limit ?? 50); setModels([]); setRecommended(""); setError(null); setNotice(null);
  }
  function detect() {
    setError(null); setNotice(null);
    startDetect(async () => {
      const r = await detectModels(tenantId, { provider, base_url: baseUrl, api_key: apiKey });
      if (!r.ok) { setError([a.errors[r.error] ?? a.errors.invalid, "message" in r ? r.message : ""].filter(Boolean).join(" ")); return; }
      setModels(r.models);
      setRecommended(r.recommended);
      // Model otomatis: pertahankan pilihan yang masih tersedia, selain itu pakai rekomendasi.
      if (!r.models.some((m) => m.id === model)) setModel(r.recommended);
      setNotice(a.detected(r.models.length));
    });
  }
  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null); setNotice(null);
    startSave(async () => {
      const r = await saveSettings(tenantId, { enabled, provider, base_url: baseUrl, model, api_key: apiKey, daily_limit: limit });
      if (r.ok) { setOpen(false); router.refresh(); } else setError(a.errors[r.error] ?? a.errors.invalid);
    });
  }
  const busy = detecting || saving;

  return (
    <>
      <Button variant="outline" onClick={() => { reset(); setOpen(true); }}><Settings2 aria-hidden="true" />{a.settings}</Button>
      <Modal open={open} onClose={() => !busy && setOpen(false)} icon={Settings2} size="lg" title={a.settings} description={a.settingsDesc} closeLabel={t.common.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            {error && <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{error}</p>}
            {!error && notice && <p role="status" className="flex-1 text-sm text-muted-foreground">{notice}</p>}
            <div className="ml-auto flex gap-2">
              <Button type="submit" form={formId} size="lg" disabled={busy || !model.trim()} aria-busy={saving}>
                {saving && <LoaderCircle className="animate-spin" aria-hidden="true" />}{saving ? a.saving : a.save}
              </Button>
            </div>
          </div>
        }>
        <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-5">
          <label className="flex items-center gap-3 text-sm font-medium">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="size-4 accent-(--primary)" />{a.enabled}
          </label>
          <fieldset>
            <legend className="mb-1.5 text-sm font-medium">{a.provider}</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {providers.map((p) => (
                <label key={p} className={`flex cursor-pointer items-center gap-2.5 rounded-lg border p-3 text-sm ${provider === p ? "border-primary bg-primary/5" : ""}`}>
                  <input type="radio" name="provider" value={p} checked={provider === p} className="accent-(--primary)"
                    onChange={() => { setProvider(p); setModels([]); setRecommended(""); setModel(p === current?.provider ? current.model : ""); setNotice(null); }} />
                  {a.providers[p] ?? p}
                </label>
              ))}
            </div>
            <p className="mt-2 text-xs text-muted-foreground">{selfHosted ? a.localNote : a.cloudNote}</p>
          </fieldset>
          {selfHosted && (
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">{a.baseUrl}</span>
              <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} required maxLength={300} placeholder="http://10.0.0.5:11434/v1" className={`${input} font-mono`} />
              <span className="mt-1.5 block text-xs text-muted-foreground">{a.baseUrlHint}</span>
            </label>
          )}
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">{a.apiKey}</span>
            <input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} maxLength={500} autoComplete="new-password" spellCheck={false}
              required={!keyStored && !selfHosted} placeholder={keyStored ? `••••${current?.key_hint}` : ""} className={`${input} font-mono`} />
            <span className="mt-1.5 block text-xs text-muted-foreground">{keyStored ? a.apiKeyKeep(current!.key_hint!) : selfHosted ? a.apiKeyOptional : ""}</span>
          </label>
          <div>
            <span className="mb-1.5 flex items-center justify-between text-sm font-medium">
              {a.model}
              <Button type="button" variant="outline" size="sm" onClick={detect} disabled={busy || (!apiKey && !keyStored && !selfHosted) || (selfHosted && !baseUrl)} aria-busy={detecting}>
                {detecting ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <ScanSearch aria-hidden="true" />}{detecting ? a.detecting : a.detect}
              </Button>
            </span>
            <input list={listId} value={model} onChange={(e) => setModel(e.target.value)} required maxLength={200} spellCheck={false}
              placeholder={a.modelPlaceholder} aria-label={a.model} className={`${input} font-mono`} />
            <datalist id={listId}>
              {models.map((m) => <option key={m.id} value={m.id}>{m.name !== m.id ? m.name : ""}{m.id === recommended ? ` (${a.recommended})` : ""}</option>)}
            </datalist>
            {models.length > 0 && (
              <div className="mt-2 flex max-h-32 flex-wrap gap-1.5 overflow-y-auto">
                {models.map((m) => (
                  <button key={m.id} type="button" onClick={() => setModel(m.id)}
                    className={`rounded-md border px-2 py-0.5 font-mono text-xs ${m.id === model ? "border-primary bg-primary/10" : "hover:bg-muted"}`}>
                    {m.id}{m.id === recommended && <span className="ml-1 text-primary">★</span>}
                  </button>
                ))}
              </div>
            )}
          </div>
          <label className="block max-w-56">
            <span className="mb-1.5 block text-sm font-medium">{a.dailyLimit}</span>
            <input type="number" min={1} max={1000} value={limit} onChange={(e) => setLimit(Number(e.target.value))} className={input} />
          </label>
        </form>
      </Modal>
    </>
  );
}
