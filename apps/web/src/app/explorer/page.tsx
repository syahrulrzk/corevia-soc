import type { Metadata } from "next";
import Link from "next/link";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { SeverityBadge } from "@/components/dashboard/parts";
import { severities, severityMeta } from "@/components/dashboard/types";
import { Button } from "@/components/ui/button";
import { explorerHref, explorerRanges, MAX_PAGE, PAGE_SIZE, parseFilters } from "@/lib/filters";
import { getT } from "@/lib/i18n/server";
import { requireTenant } from "@/lib/server/access";
import { core, CoreError } from "@/lib/server/core";
import type { LogEvent } from "@/lib/server/search";

export const metadata: Metadata = { title: "Log Explorer · COREVIA SOC" };

type Params = Promise<Record<string, string | string[] | undefined>>;
const field = "w-full rounded-md border bg-background px-2 py-1.5 text-sm";
const timeFor = (tag: string) => new Intl.DateTimeFormat(tag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

function Input({ name, label, value, placeholder }: { name: string; label: string; value: string; placeholder?: string }) {
  return (
    <label className="text-xs text-muted-foreground">
      {label}
      <input name={name} defaultValue={value} placeholder={placeholder} maxLength={200} className={`${field} mt-1 font-mono text-foreground`} />
    </label>
  );
}

async function Explorer({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { tenants, tenant } = await requireTenant(params.tenant);
  if (!tenant) return <p className="p-6">Akun ini belum punya akses ke tenant mana pun.</p>;
  const f = parseFilters(params);
  const { t } = await getT();
  const x = t.explorer;
  const time = timeFor(t.localeTag);

  // Lewat core-api: akses tenant dicek, pencarian dicatat (audit log.search), baru OpenSearch dibaca.
  const sources = (await core<{ sources: string[] }>(`/v1/tenants/${tenant.id}/sources`)).sources.map((name) => ({ name }));
  const result = await core<{ total: number; events: LogEvent[] }>(`/v1/tenants/${tenant.id}/events/search`, { method: "POST", body: f })
    .then((r) => ({ ...r, error: null as string | null }))
    .catch((error) => {
      unstable_rethrow(error); // sinyal internal Next (redirect) tidak boleh tertelan
      console.error("explorer:", error instanceof Error ? error.message : "unknown");
      const invalidIp = error instanceof CoreError && error.code === "invalid_ip";
      return { total: 0, events: [] as LogEvent[], error: invalidIp ? x.invalidIp : x.failed };
    });
  const pages = Math.min(MAX_PAGE, Math.max(1, Math.ceil(result.total / PAGE_SIZE)));

  return (
    <div className="space-y-4">

      {/* key: isi form mengikuti URL saat berpindah lewat tautan */}
      <form key={JSON.stringify([tenant.id, f])} action="/explorer" className="rounded-2xl border bg-card p-5 shadow-sm shadow-black/[0.03]">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <label className="text-xs text-muted-foreground">
            {t.common.tenant}
            <select name="tenant" defaultValue={tenant.id} className={`${field} mt-1 text-foreground`}>
              {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground">
            {t.common.timeRange}
            <select name="range" defaultValue={f.range} className={`${field} mt-1 text-foreground`}>
              {(Object.keys(explorerRanges) as (keyof typeof explorerRanges)[]).map((v) => <option key={v} value={v}>{t.ranges[v]}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground">
            {x.severity}
            <select name="severity" defaultValue={f.severity} className={`${field} mt-1 text-foreground`}>
              <option value="">{t.common.all}</option>
              {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground">
            {x.source}
            <select name="source" defaultValue={f.source} className={`${field} mt-1 text-foreground`}>
              <option value="">{t.common.all}</option>
              {sources.map((s) => <option key={s.name} value={s.name}>{s.name}</option>)}
            </select>
          </label>
          <Input name="host" label={x.host} value={f.host} />
          <Input name="ip" label={x.ip} value={f.ip} />
          <Input name="category" label={x.category} value={f.category} />
          <Input name="tactic" label={x.tactic} value={f.tactic} />
        </div>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <div className="min-w-56 flex-1">
            <Input name="q" label={x.text} value={f.q} placeholder={x.textPlaceholder} />
          </div>
          <Button type="submit" size="lg">{t.common.search}</Button>
          <Link href={explorerHref(tenant.id, {})} className="py-2 text-sm text-link underline underline-offset-4">{t.common.reset}</Link>
        </div>
      </form>

      {result.error ? (
        <p role="alert" className="rounded-xl border border-(--sev-critical) bg-card p-4 text-sm">{result.error}</p>
      ) : (
        <p className="text-sm text-muted-foreground" role="status">
          {x.summary(result.total.toLocaleString(t.localeTag), f.page, pages)}
        </p>
      )}

      <ul className="divide-y overflow-hidden rounded-2xl border bg-card shadow-sm shadow-black/[0.03] empty:hidden">
        {result.events.map((e) => {
          const { raw_event, ...normalized } = e;
          return (
            <li key={e.event_id}>
              <details>
                <summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm hover:bg-muted/70">
                  <span className="font-mono text-xs tabular-nums text-muted-foreground">{time.format(new Date(e.event_time))}</span>
                  <SeverityBadge severity={e.severity} />
                  <span className="min-w-40 flex-1 truncate">{e.message || t.time.noMessage}</span>
                  <span className="font-mono text-xs">{e.hostname || "-"}</span>
                  <span className="font-mono text-xs">{e.source_ip || "-"}</span>
                  <span className="text-xs text-muted-foreground">{e.source_name}</span>
                </summary>
                {/* Isi log tidak tepercaya: hanya dirender sebagai teks. */}
                <div className="grid gap-3 border-t p-3 lg:grid-cols-2">
                  <div>
                    <h2 className="text-xs font-semibold">{x.normalized}</h2>
                    <pre className="mt-1 rounded-lg bg-muted p-3 font-mono text-xs break-all whitespace-pre-wrap">{JSON.stringify(normalized, null, 2)}</pre>
                  </div>
                  <div>
                    <h2 className="text-xs font-semibold">{x.raw}</h2>
                    <pre className="mt-1 rounded-lg bg-muted p-3 font-mono text-xs break-all whitespace-pre-wrap">{raw_event}</pre>
                    {e.source_ip && (
                      <Link href={explorerHref(tenant.id, { range: f.range, ip: e.source_ip })} className="mt-2 inline-block text-sm text-link underline underline-offset-4">
                        {x.traceIp}
                      </Link>
                    )}
                    <Link href={`/incidents/new?tenant=${tenant.id}&event=${e.event_id}`} className="mt-2 ml-4 inline-block text-sm text-link underline underline-offset-4">
                      {t.incidents.createFromEvent}
                    </Link>
                  </div>
                </div>
              </details>
            </li>
          );
        })}
      </ul>

      <nav aria-label={x.pagination} className="flex gap-4 text-sm text-link">
        {f.page > 1 && <Link href={explorerHref(tenant.id, { ...f, page: f.page - 1 })}>{x.prev}</Link>}
        {f.page < pages && <Link href={explorerHref(tenant.id, { ...f, page: f.page + 1 })}>{x.next}</Link>}
      </nav>
    </div>
  );
}

export default function ExplorerPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="explorer">
        <Explorer searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
