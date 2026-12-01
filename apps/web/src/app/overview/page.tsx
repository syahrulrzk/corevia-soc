import { ArrowUpRight, Building2, Plug, ShieldAlert, Siren } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, StatCard } from "@/components/dashboard/parts";
import { severityMeta } from "@/components/dashboard/types";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";
import { integrationHealth, tenantSummary } from "@/lib/server/search";

export const metadata: Metadata = { title: "Overview · COREVIA SOC" };

async function Content() {
  const { session, tenants } = await requireTenant(undefined);
  const { t } = await getT();
  const L = t.localeTag;
  const o = t.overview;
  if (tenants.length === 0) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, null, "overview.view");

  const rows = await Promise.all(tenants.map(async (tn) => {
    const list = await withContext({ userId: session.userId, tenantId: tn.id }, async (db) =>
      (await db.query<{ id: string; name: string }>("SELECT id, name FROM integrations WHERE tenant_id = $1 AND enabled", [tn.id])).rows);
    const [summary, health] = await Promise.all([
      tenantSummary(tn.id).catch(() => null),
      integrationHealth(tn.id, list, t).catch(() => []),
    ]);
    return { ...tn, summary, active: health.filter((h) => h.ok).length, sources: list.length };
  }));
  const sum = (f: (r: (typeof rows)[number]) => number) => rows.reduce((n, r) => n + f(r), 0);

  return (
    <>
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard label={o.tenants} value={rows.length} icon={Building2} locale={L} />
        <StatCard label={o.events24} value={sum((r) => r.summary?.total ?? 0)} icon={ShieldAlert} locale={L} />
        <StatCard label={o.critical24} value={sum((r) => r.summary?.critical ?? 0)} color={severityMeta.critical.color} locale={L} />
        <StatCard label={o.activeSources} value={`${sum((r) => r.active)}/${sum((r) => r.sources)}`} icon={Plug} />
      </div>

      <section>
        <h2 className="font-heading mb-3 text-xl font-semibold">{o.perTenant}</h2>
        <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((r) => {
            const s = r.summary;
            const state = !s ? [o.unreadable, "var(--sev-high)"] : s.total === 0 ? [o.empty, "var(--sev-low)"]
              : s.critical > 0 ? [o.attention, "var(--sev-critical)"] : [o.normal, "var(--status-good)"];
            return (
              <li key={r.id}>
                <Link href={`/dashboard?tenant=${r.id}`} className="group block rounded-2xl border bg-card p-5 shadow-sm shadow-black/[0.03] transition hover:-translate-y-0.5 hover:border-primary/50 hover:shadow-md">
                  <div className="flex items-start justify-between gap-3">
                    <span className="flex items-center gap-3">
                      <span className="grid size-10 place-items-center rounded-xl bg-muted font-semibold text-secondary">{(r.name.split(" ").at(-1) ?? r.name).slice(0, 1)}</span>
                      <span>
                        <span className="font-heading block text-lg font-semibold">{r.name}</span>
                        <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                          <span aria-hidden="true" className="size-1.5 rounded-full" style={{ background: state[1] }} />{state[0]}
                        </span>
                      </span>
                    </span>
                    <ArrowUpRight className="size-4 text-muted-foreground transition group-hover:text-foreground" aria-hidden="true" />
                  </div>
                  <dl className="mt-5 grid grid-cols-3 gap-2 text-center">
                    {[[o.events24Short, s?.total ?? "-"], ["Critical", s?.critical ?? "-"], ["High", s?.high ?? "-"]].map(([k, v]) => (
                      <div key={k} className="rounded-xl bg-muted/60 py-2.5">
                        <dt className="text-[11px] text-muted-foreground">{k}</dt>
                        <dd className="text-xl font-semibold tabular-nums">{typeof v === "number" ? v.toLocaleString(L) : v}</dd>
                      </div>
                    ))}
                  </dl>
                  <p className="mt-3 flex items-center gap-1.5 text-xs text-muted-foreground"><Siren className="size-3.5" aria-hidden="true" />{o.sourcesActive(r.active, r.sources)}</p>
                </Link>
              </li>
            );
          })}
        </ul>
      </section>
    </>
  );
}

export default function OverviewPage() {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="overview">
        <Content />
      </AppShell>
    </Suspense>
  );
}
