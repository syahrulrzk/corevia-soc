"use client";

import { Check, CircleAlert, Copy, LoaderCircle, UserMinus, UserPlus } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { changeRole, invite, revoke } from "@/app/settings/users/actions";
import { Modal } from "@/components/modal";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";

const ROLES = ["viewer", "soc_analyst", "security_engineer", "tenant_admin"] as const;
const input = "w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none transition focus:border-primary focus:ring-3 focus:ring-primary/20";

function ErrorText({ text }: { text: string | null }) {
  if (!text) return null;
  return <p role="alert" className="flex flex-1 items-start gap-2 text-sm text-destructive"><CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />{text}</p>;
}

export function InviteMember({ tenantId, tenantName }: { tenantId: string; tenantName: string }) {
  const t = useT();
  const u = t.users;
  const router = useRouter();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>("soc_analyst");
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ status: "added" | "linked" | "created"; email: string; password?: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [pending, start] = useTransition();

  function reset() {
    setEmail(""); setRole("soc_analyst"); setError(null); setResult(null); setCopied(false);
  }
  function close() {
    if (pending) return;
    setOpen(false);
    reset(); // password sementara tidak disimpan setelah modal ditutup
  }
  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    start(async () => {
      const r = await invite(tenantId, email, role);
      if (r.ok) {
        setResult({ status: r.status, email: email.trim().toLowerCase(), password: r.password });
        router.refresh();
      } else setError(u.errors[r.error] ?? u.errors.invalid);
    });
  }

  return (
    <>
      <Button onClick={() => { reset(); setOpen(true); }}><UserPlus aria-hidden="true" />{u.invite}</Button>
      <Modal open={open} onClose={close} icon={UserPlus} size="md" title={u.inviteTitle} description={u.inviteDesc(tenantName)} closeLabel={u.close}
        footer={result ? (
          <div className="flex justify-end"><Button size="lg" onClick={close}>{u.done}</Button></div>
        ) : (
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={close} disabled={pending}>{u.cancel}</Button>
              <Button type="submit" form={formId} size="lg" disabled={pending} aria-busy={pending}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? u.sending : u.send}
              </Button>
            </div>
          </div>
        )}>
        {result ? (
          <div className="space-y-4 text-sm" role="status">
            {result.status === "created" ? (
              <>
                <p>{u.created(result.email)}</p>
                <div>
                  <span className="mb-1.5 block font-medium">{u.tempPassword}</span>
                  <div className="flex gap-2">
                    <code className="flex-1 rounded-lg border bg-muted px-3 py-2 font-mono text-base tracking-wider select-all">{result.password}</code>
                    <Button variant="outline" size="lg" onClick={async () => {
                      try { await navigator.clipboard.writeText(result.password ?? ""); setCopied(true); } catch { /* clipboard ditolak: teks tetap bisa dipilih */ }
                    }}>
                      {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}{copied ? u.copied : u.copy}
                    </Button>
                  </div>
                </div>
              </>
            ) : <p>{result.status === "added" ? u.added(result.email) : u.linked(result.email)}</p>}
          </div>
        ) : (
          <form id={formId} onSubmit={submit} autoComplete="off" className="space-y-5">
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">{u.email}</span>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={254} autoFocus
                placeholder={u.emailPlaceholder} className={input} spellCheck={false} />
            </label>
            <fieldset>
              <legend className="mb-1.5 text-sm font-medium">{u.role}</legend>
              <div className="grid gap-2 sm:grid-cols-2">
                {ROLES.map((r) => (
                  <label key={r} className={`flex cursor-pointer gap-2.5 rounded-lg border p-3 text-sm ${role === r ? "border-primary bg-primary/5" : ""}`}>
                    <input type="radio" name="role" value={r} checked={role === r} onChange={() => setRole(r)} className="mt-0.5 accent-(--primary)" />
                    <span><span className="block font-medium">{u.roles[r]}</span><span className="text-xs text-muted-foreground">{u.roleHelp[r]}</span></span>
                  </label>
                ))}
              </div>
            </fieldset>
          </form>
        )}
      </Modal>
    </>
  );
}

export function RoleSelect({ tenantId, userId, username, role }: { tenantId: string; userId: string; username: string; role: string }) {
  const u = useT().users;
  const router = useRouter();
  const [value, setValue] = useState(role);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <span className="flex items-center gap-2">
      <select aria-label={u.roleFor(username)} value={value} disabled={pending} aria-busy={pending}
        className="rounded-lg border bg-background px-2 py-1.5 text-sm"
        onChange={(e) => {
          const next = e.target.value;
          const prev = value;
          setValue(next);
          setError(null);
          start(async () => {
            const r = await changeRole(tenantId, userId, next);
            if (r.ok) router.refresh();
            else { setValue(prev); setError(u.errors[r.error] ?? u.errors.invalid); }
          });
        }}>
        {ROLES.map((r) => <option key={r} value={r}>{u.roles[r]}</option>)}
      </select>
      {pending && <LoaderCircle className="size-4 animate-spin text-muted-foreground" aria-label={u.saving} />}
      {error && <span role="alert" className="text-xs text-destructive">{error}</span>}
    </span>
  );
}

export function RevokeMember({ tenantId, tenantName, userId, username }: { tenantId: string; tenantName: string; userId: string; username: string }) {
  const u = useT().users;
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  return (
    <>
      <Button size="icon-sm" variant="ghost" aria-label={`${u.remove}: ${username}`} title={u.remove} onClick={() => { setError(null); setOpen(true); }}>
        <UserMinus aria-hidden="true" />
      </Button>
      <Modal open={open} onClose={() => !pending && setOpen(false)} icon={UserMinus} size="md" title={u.removeTitle} closeLabel={u.close}
        footer={
          <div className="flex flex-wrap items-center gap-3">
            <ErrorText text={error} />
            <div className="ml-auto flex gap-2">
              <Button type="button" variant="ghost" size="lg" onClick={() => setOpen(false)} disabled={pending}>{u.cancel}</Button>
              <Button size="lg" variant="destructive" disabled={pending} aria-busy={pending} onClick={() => start(async () => {
                const r = await revoke(tenantId, userId);
                if (r.ok) { setOpen(false); router.refresh(); } else setError(u.errors[r.error] ?? u.errors.invalid);
              })}>
                {pending && <LoaderCircle className="animate-spin" aria-hidden="true" />}{pending ? u.removing : u.remove}
              </Button>
            </div>
          </div>
        }>
        <p className="text-sm">{u.removeBody(username, tenantName)}</p>
      </Modal>
    </>
  );
}
