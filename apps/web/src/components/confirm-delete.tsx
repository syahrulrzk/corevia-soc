"use client";

import { CircleAlert, LoaderCircle, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";

export type DeleteLabels = { button: string; title: string; body: string; typeToConfirm: string; confirm: string; deleting: string; cancel: string; close: string };

/**
 * Hapus dengan konfirmasi: user harus mengetik `expected` (nama atau slug) persis.
 * Server memeriksa ulang konfirmasi yang sama; tombol di sini hanya kenyamanan.
 */
export function ConfirmDelete({ expected, labels: l, action, errors, done }: {
  expected: string; labels: DeleteLabels; errors: Record<string, string>;
  action: (confirm: string) => Promise<{ ok: true } | { ok: false; error: string }>; done: string;
}) {
  const router = useRouter();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await action(typed);
      if (r.ok) {
        setOpen(false);
        router.replace(done);
        router.refresh();
      } else {
        setError(errors[r.error] ?? errors.invalid ?? r.error);
      }
    });
  }

  return (
    <>
      <Button size="sm" variant="destructive" onClick={() => { setTyped(""); setError(null); setOpen(true); }}>
        <Trash2 aria-hidden="true" />{l.button}
      </Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={Trash2} size="md" title={l.title} closeLabel={l.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            {error && <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{error}</p>}
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={() => setOpen(false)} disabled={pending}>{l.cancel}</Button>
              <Button type="submit" form={id} size="lg" variant="destructive" disabled={pending || typed !== expected} aria-busy={pending}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? l.deleting : l.confirm}
              </Button>
            </div>
          </div>
        }>
        <form id={id} onSubmit={submit} className="space-y-4">
          <p className="text-sm">{l.body}</p>
          <label className="block text-sm">
            <span className="mb-1.5 block">{l.typeToConfirm} <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{expected}</code></span>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus autoComplete="off" spellCheck={false}
              className="w-full rounded-lg border bg-background px-3 py-2 font-mono text-sm outline-none focus:border-destructive focus:ring-3 focus:ring-destructive/20" />
          </label>
        </form>
      </Modal>
    </>
  );
}
