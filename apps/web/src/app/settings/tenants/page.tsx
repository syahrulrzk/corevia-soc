import { Building2, CircleCheck, CircleAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState } from "@/components/dashboard/parts";
import { RetentionForm } from "@/components/retention-form";
import { AddTenantModal, DeleteTenant, EditTenantModal } from "@/components/tenant-modals";
import { Button } from "@/components/ui/button";
import { tenantLabels } from "@/lib/labels";
import { core, type Me } from "@/lib/server/core";
import { getT } from "@/lib/i18n/server";
import { requireSession } from "@/lib/server/access";
import { withContext } from "@/lib/server/db";
import { oldestEvent } from "@/lib/server/search";
import { retentionOptions } from "@/lib/retention";

export const metadata: Metadata = { title: "Tenants · COREVIA SOC" };

type Row = { id: string; name: string; slug: string; created_at: Date; members: number; retention_days: number; can_manage: boolean };
type Run = { at: Date; deleted: number } | null;

async function Content({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const session = await requireSession();
  const { t } = await getT();
  const tt = t.tenants;
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric" });
  const dateTime = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const rows = await withContext({ userId: session.userId }, async (db) =>
    (await db.query<Row>(
      `SELECT t.id, t.name, t.slug, t.created_at, t.retention_days, count(m.user_id)::int AS members,
              app_is_platform_admin() OR EXISTS (SELECT 1 FROM memberships o WHERE o.tenant_id = t.id AND o.user_id = app_user_id() AND o.role = 'tenant_admin') AS can_manage
         FROM tenants t LEFT JOIN memberships m ON m.tenant_id = t.id GROUP BY t.id ORDER BY t.name`)).rows);
  // retention_runs hanya terbaca dalam konteks tenant-nya (RLS), jadi satu transaksi per tenant.
  const extra = await Promise.all(rows.map(async (tn) => {
    const run = await withContext({ userId: session.userId, tenantId: tn.id }, async (db): Promise<Run> => {
      const r = (await db.query<{ at: Date; deleted: number }>(
        `SELECT at, cardinality(deleted_indices) AS deleted FROM retention_runs
          WHERE tenant_id = $1 AND NOT dry_run AND error IS NULL AND cardinality(deleted_indices) > 0 ORDER BY at DESC LIMIT 1`, [tn.id])).rows[0];
      return r ?? null;
    });
    const oldest = await oldestEvent(tn.id).catch(() => undefined);
    return { run, oldest };
  }));
  const daysLabels = retentionOptions.map((n) => tt.days(n));
  const me = await core<Me>("/v1/me");
  const labels = tenantLabels(t);
  const notice = typeof sp.error === "string" ? { ok: false, text: tt.errors[sp.error] ?? tt.errors.invalid }
    : sp.saved ? { ok: true, text: tt.saved } : sp.created ? { ok: true, text: tt.createdNotice }
    : sp.deleted ? { ok: true, text: t.tenantForm.deleted } : null;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {notice ? (
          <p role={notice.ok ? "status" : "alert"} className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-sm ${notice.ok ? "" : "border-destructive/40 text-destructive"}`}>
            {notice.ok ? <CircleCheck className="size-4 text-emerald-600" aria-hidden="true" /> : <CircleAlert className="size-4" aria-hidden="true" />}
            {notice.text}
          </p>
        ) : <span />}
        {me.user.is_platform_admin
          ? <AddTenantModal labels={labels} retentionOptions={retentionOptions} />
          : <Button disabled>{tt.add}</Button>}
      </div>
      {rows.length === 0 ? <EmptyState text={tt.empty} /> : (
        <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((tn, i) => (
            <li key={tn.id} id={`tenant-${tn.id}`} className="scroll-mt-24 rounded-2xl border bg-card p-5 shadow-sm shadow-black/[0.03]">
              <span className="flex items-center gap-3">
                <span className="grid size-11 place-items-center rounded-xl bg-muted text-secondary"><Building2 className="size-5" aria-hidden="true" /></span>
                <span>
                  <span className="font-heading block text-lg font-semibold">{tn.name}</span>
                  <span className="font-mono text-xs text-muted-foreground">{tn.slug}</span>
                </span>
              </span>
              <dl className="mt-4 grid grid-cols-2 gap-2 text-sm">
                <div><dt className="text-xs text-muted-foreground">{tt.members}</dt><dd>{tt.membersCount(tn.members)}</dd></div>
                <div><dt className="text-xs text-muted-foreground">{tt.created}</dt><dd>{date.format(tn.created_at)}</dd></div>
                <div><dt className="text-xs text-muted-foreground">{tt.retention}</dt><dd className="font-medium">{tt.days(tn.retention_days)}</dd></div>
                <div><dt className="text-xs text-muted-foreground">{tt.oldest}</dt>
                  <dd>{extra[i].oldest === undefined ? "—" : extra[i].oldest ? date.format(extra[i].oldest) : tt.noData}</dd></div>
                <div className="col-span-2"><dt className="text-xs text-muted-foreground">{tt.lastRun}</dt>
                  <dd>{extra[i].run ? tt.lastRunText(extra[i].run!.deleted, dateTime.format(extra[i].run!.at)) : tt.never}</dd></div>
              </dl>
              {tn.can_manage && (
                <div className="mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
                  <EditTenantModal tenantId={tn.id} current={tn.name} labels={labels} />
                  {me.user.is_platform_admin && <span className="ml-auto"><DeleteTenant tenantId={tn.id} slug={tn.slug} labels={labels} /></span>}
                </div>
              )}
              {tn.can_manage && (
                <div className="mt-3">
                  <RetentionForm tenantId={tn.id} slug={tn.slug} current={tn.retention_days}
                    labels={{ change: tt.change, save: tt.save, saving: tt.saving, cancel: tt.cancel, hint: tt.retentionHint, confirm: tt.confirm(tn.slug), days: daysLabels }} />
                </div>
              )}
              <div className="mt-4 flex gap-3 text-sm">
                <Link href={`/dashboard?tenant=${tn.id}`} className="text-link hover:underline">{tt.dashboard}</Link>
                <Link href={`/integrations?tenant=${tn.id}`} className="text-link hover:underline">{tt.integrations}</Link>
              </div>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export default function TenantsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="tenants"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
