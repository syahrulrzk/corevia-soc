"use client";

import { Building2, CircleAlert, LoaderCircle, Pencil, Plus } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { addTenant, removeTenant, renameTenant } from "@/app/settings/tenants/actions";
import { ConfirmDelete, type DeleteLabels } from "@/components/confirm-delete";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";

export type TenantLabels = {
  add: string; addTitle: string; addDescription: string; edit: string; editTitle: string; name: string; namePlaceholder: string;
  slug: string; slugHint: string; retention: string; submit: string; save: string; saving: string; cancel: string; close: string;
  days: string[]; errors: Record<string, string>; remove: DeleteLabels;
};

const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20";
const slugify = (s: string) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

function Footer({ formId, error, pending, label, saving, cancel, onCancel, disabled }: {
  formId: string; error: string | null; pending: boolean; label: string; saving: string; cancel: string; onCancel: () => void; disabled?: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      {error && <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{error}</p>}
      <div className="ml-auto flex gap-2">
        <Button type="button" variant="ghost" size="lg" onClick={onCancel} disabled={pending}>{cancel}</Button>
        <Button type="submit" form={formId} size="lg" disabled={pending || disabled} aria-busy={pending}>
          {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? saving : label}
        </Button>
      </div>
    </div>
  );
}

export function AddTenantModal({ labels: l, retentionOptions }: { labels: TenantLabels; retentionOptions: readonly number[] }) {
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [retention, setRetention] = useState(30);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await addTenant({ name, slug, retention_days: retention });
      if (r.ok) {
        setOpen(false);
        router.replace(`/settings/tenants?created=1#tenant-${r.id}`);
        router.refresh();
      } else setError(l.errors[r.error] ?? l.errors.invalid);
    });
  }

  return (
    <>
      <Button onClick={() => { setName(""); setSlug(""); setSlugTouched(false); setRetention(30); setError(null); setOpen(true); }}>
        <Plus aria-hidden="true" />{l.add}
      </Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={Building2} size="md" title={l.addTitle} description={l.addDescription} closeLabel={l.close}
        footer={<Footer formId={formId} error={error} pending={pending} label={l.submit} saving={l.saving} cancel={l.cancel} onCancel={() => setOpen(false)} />}>
        <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-5">
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">{l.name}</span>
            <input value={name} autoFocus required minLength={2} maxLength={100} placeholder={l.namePlaceholder} className={input}
              onChange={(e) => { setName(e.target.value); if (!slugTouched) setSlug(slugify(e.target.value)); }} />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">{l.slug}</span>
            <input value={slug} required pattern="[a-z0-9\-]{2,63}" maxLength={63} className={`${input} font-mono`}
              onChange={(e) => { setSlugTouched(true); setSlug(e.target.value.toLowerCase()); }} />
            <span className="mt-1.5 block text-xs text-muted-foreground">{l.slugHint}</span>
          </label>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">{l.retention}</span>
            <select value={retention} onChange={(e) => setRetention(Number(e.target.value))} className={input}>
              {retentionOptions.map((n, i) => <option key={n} value={n}>{l.days[i]}</option>)}
            </select>
          </label>
        </form>
      </Modal>
    </>
  );
}

export function EditTenantModal({ tenantId, current, labels: l }: { tenantId: string; current: string; labels: TenantLabels }) {
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(current);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await renameTenant(tenantId, name);
      if (r.ok) {
        setOpen(false);
        router.refresh();
      } else setError(l.errors[r.error] ?? l.errors.invalid);
    });
  }

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => { setName(current); setError(null); setOpen(true); }}><Pencil aria-hidden="true" />{l.edit}</Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={Pencil} size="md" title={l.editTitle} description={current} closeLabel={l.close}
        footer={<Footer formId={formId} error={error} pending={pending} label={l.save} saving={l.saving} cancel={l.cancel} onCancel={() => setOpen(false)} disabled={name.trim() === current} />}>
        <form id={formId} onSubmit={submit} autoComplete="off">
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">{l.name}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} autoFocus required minLength={2} maxLength={100} className={input} />
          </label>
        </form>
      </Modal>
    </>
  );
}

export function DeleteTenant({ tenantId, slug, labels: l }: { tenantId: string; slug: string; labels: TenantLabels }) {
  return <ConfirmDelete expected={slug} labels={l.remove} errors={l.errors} action={(c) => removeTenant(tenantId, c)} done="/settings/tenants?deleted=1" />;
}
