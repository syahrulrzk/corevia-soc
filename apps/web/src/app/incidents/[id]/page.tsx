import { FileSearch, History, NotebookPen, Settings2, Text } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, SeverityBadge } from "@/components/dashboard/parts";
import { severities, severityMeta } from "@/components/dashboard/types";
import { FormError, StatusBadge } from "@/components/incident-badges";
import { Button } from "@/components/ui/button";
import { explorerHref } from "@/lib/filters";
import { statuses } from "@/lib/incidents";
import { getT } from "@/lib/i18n/server";
import { requireTenant } from "@/lib/server/access";
import { incidentDetail } from "@/lib/server/incidents";
import { addNote, updateIncident } from "../actions";

export const metadata: Metadata = { title: "Incident · COREVIA SOC" };
type Props = { params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> };
const input = "mt-1 w-full rounded-lg border bg-background px-3 py-2 text-sm";

async function Content({ params, searchParams }: Props) {
  const [{ id }, sp] = await Promise.all([params, searchParams]);
  const { tenants } = await requireTenant(sp.tenant);
  const { t } = await getT();
  const it = t.incidents;
  const tenant = tenants.find((x) => x.id === sp.tenant);
  if (!tenant || !/^[0-9a-f-]{36}$/.test(id)) return <EmptyState text={it.errors.notfound} />;

  const data = await incidentDetail(tenant.id, id);
  if (!data) return <EmptyState text={it.errors.notfound} />;
  const { incident: inc, writable, users, events } = data;
  const detail = { notes: data.notes, history: data.history };
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const error = typeof sp.error === "string" ? it.errors[sp.error] : undefined;
  const userName = (uid: string | null) => (uid ? users.find((u) => u.id === uid)?.username ?? "—" : it.unassigned);
  const value = (key: string, v: string | null) =>
    key === "status" ? it.statuses[v ?? ""] ?? v : key === "severity" ? severityMeta[v as keyof typeof severityMeta]?.label ?? v : userName(v);

  return (
    <div className="space-y-5">
      <Link href={`/incidents?tenant=${tenant.id}`} className="text-sm text-link hover:underline">{it.back}</Link>
      <section className="rounded-2xl border border-l-4 bg-card p-5 shadow-sm shadow-black/[0.03]" style={{ borderLeftColor: severityMeta[inc.severity].color }}>
        <p className="font-mono text-xs text-muted-foreground">{it.number(inc.number)} · {tenant.name}</p>
        <h2 className="font-heading mt-1 text-2xl font-semibold">{inc.title}</h2>
        <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
          <SeverityBadge severity={inc.severity} />
          <StatusBadge status={inc.status} label={it.statuses[inc.status]} />
          <span className="text-muted-foreground">{it.assignee}: {inc.assignee ?? it.unassigned}</span>
          <span className="text-muted-foreground">· {it.openedBy(inc.created_by ?? "—", date.format(inc.created_at))}</span>
        </div>
      </section>
      <FormError message={error} />

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <Panel title={it.description} icon={Text}>
            {inc.description ? <p className="text-sm whitespace-pre-wrap">{inc.description}</p> : <p className="text-sm text-muted-foreground">—</p>}
          </Panel>

          <Panel title={it.events} icon={FileSearch}>
            {events.length === 0 ? <EmptyState text={it.noEvents} /> : (
              <ul className="space-y-2">
                {events.map((e) => (
                  <li key={e.event_id} className="rounded-xl border bg-background/40 p-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={e.severity} />
                      <span className="text-xs text-muted-foreground">{date.format(new Date(e.event_time))}</span>
                      <span className="text-xs text-muted-foreground">· {e.source_name}</span>
                    </div>
                    <p className="mt-1 font-medium">{e.message || t.time.noMessage}</p>
                    <p className="font-mono text-xs text-muted-foreground">{e.hostname || "-"} · {e.source_ip || "-"}</p>
                    {e.source_ip && <Link href={explorerHref(tenant.id, { range: "7d", ip: e.source_ip })} className="mt-1 inline-block text-xs text-link hover:underline">{t.explorer.traceIp}</Link>}
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title={it.notes} icon={NotebookPen}>
            <div id="notes" />
            {detail.notes.length === 0 ? <EmptyState text={it.noNotes} /> : (
              <ul className="space-y-3">
                {detail.notes.map((n) => (
                  <li key={n.id} className="rounded-xl border bg-background/40 p-3">
                    <p className="text-xs text-muted-foreground"><span className="font-medium text-foreground">{n.author ?? "—"}</span> · {date.format(n.created_at)}</p>
                    <p className="mt-1 text-sm whitespace-pre-wrap">{n.body}</p>
                  </li>
                ))}
              </ul>
            )}
            {writable && (
              <form action={addNote} className="mt-4 space-y-2">
                <input type="hidden" name="tenant" value={tenant.id} />
                <input type="hidden" name="id" value={inc.id} />
                <textarea name="body" required rows={3} maxLength={5000} placeholder={it.notePlaceholder} aria-label={it.addNote} className={input} />
                <Button type="submit">{it.addNote}</Button>
              </form>
            )}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title={it.manage} icon={Settings2}>
            {!writable ? <p className="text-sm text-muted-foreground">{it.readOnly}</p> : (
              <form action={updateIncident} className="space-y-3">
                <input type="hidden" name="tenant" value={tenant.id} />
                <input type="hidden" name="id" value={inc.id} />
                <label className="block text-sm font-medium">{it.status}
                  <select name="status" defaultValue={inc.status} className={input}>
                    {statuses.map((s) => <option key={s} value={s}>{it.statuses[s]}</option>)}
                  </select>
                </label>
                <label className="block text-sm font-medium">{it.severity}
                  <select name="severity" defaultValue={inc.severity} className={input}>
                    {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
                  </select>
                </label>
                <label className="block text-sm font-medium">{it.assignee}
                  <select name="assignee" defaultValue={inc.assignee_id ?? ""} className={input}>
                    <option value="">{it.unassigned}</option>
                    {users.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
                  </select>
                </label>
                <Button type="submit" className="w-full">{it.save}</Button>
              </form>
            )}
          </Panel>

          <Panel title={it.timeline} icon={History}>
            <ol className="space-y-3 border-l pl-4">
              {detail.history.map((h) => (
                <li key={h.id} className="relative text-sm">
                  <span aria-hidden="true" className="absolute top-1.5 -left-[21px] size-2.5 rounded-full border-2 border-card bg-secondary" />
                  <p><span className="font-medium">{h.username ?? "—"}</span> {it.actions[h.action] ?? h.action}</p>
                  {Object.entries(h.detail.changes ?? {}).map(([k, [from, to]]) => (
                    <p key={k} className="text-xs text-muted-foreground">{it.fields[k] ?? k}: {value(k, from)} → {value(k, to)}</p>
                  ))}
                  <p className="text-xs text-muted-foreground">{date.format(h.at)}</p>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>
    </div>
  );
}

export default function IncidentPage(props: Props) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="incidents"><Content {...props} /></AppShell>
    </Suspense>
  );
}
