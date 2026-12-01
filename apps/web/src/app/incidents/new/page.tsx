import { FileSearch, Siren } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState, Panel, SeverityBadge } from "@/components/dashboard/parts";
import { severities, severityMeta } from "@/components/dashboard/types";
import { FormError } from "@/components/incident-badges";
import { Button } from "@/components/ui/button";
import { getT } from "@/lib/i18n/server";
import { requireTenant } from "@/lib/server/access";
import { getEvent } from "@/lib/server/incidents";
import { createIncident } from "../actions";

export const metadata: Metadata = { title: "New incident · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const input = "mt-1 w-full rounded-lg border bg-background px-3 py-2 text-sm";

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const it = t.incidents;
  if (!tenant || (typeof params.tenant === "string" && params.tenant !== tenant.id)) return <EmptyState text={t.common.noTenant} />;
  // Petunjuk UI saja; core-api/PostgreSQL tetap menolak tulisan dari viewer.
  if (!tenant.can_write) return <FormError message={it.readOnly} />;

  const eventId = typeof params.event === "string" && /^[0-9a-f]{64}$/.test(params.event) ? params.event : "";
  const event = eventId ? (await getEvent(tenant.id, eventId).catch(() => null)) ?? undefined : undefined;
  const error = typeof params.error === "string" ? it.errors[params.error] : undefined;
  const time = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", dateStyle: "medium", timeStyle: "medium" });

  return (
    <div className="grid gap-5 lg:grid-cols-3">
      <Panel title={it.create} icon={Siren} description={tenant.name} className="lg:col-span-2">
        <FormError message={error} />
        <form action={createIncident} className="mt-2 space-y-4">
          <input type="hidden" name="tenant" value={tenant.id} />
          {event && <input type="hidden" name="event" value={eventId} />}
          <label className="block text-sm font-medium">{it.titleLabel}
            <input name="title" required minLength={3} maxLength={200} defaultValue={event?.message?.slice(0, 200) ?? ""} className={input} />
          </label>
          <label className="block text-sm font-medium">{it.severity}
            <select name="severity" defaultValue={event?.severity ?? "medium"} className={input}>
              {severities.map((s) => <option key={s} value={s}>{severityMeta[s].label}</option>)}
            </select>
          </label>
          <label className="block text-sm font-medium">{it.description}
            <textarea name="description" rows={6} maxLength={5000} placeholder={it.descriptionPlaceholder} className={input} />
          </label>
          <div className="flex items-center gap-3">
            <Button type="submit" size="lg">{it.create}</Button>
            <Link href={`/incidents?tenant=${tenant.id}`} className="text-sm text-link hover:underline">{it.back}</Link>
          </div>
        </form>
      </Panel>
      {event && (
        <Panel title={it.fromEvent} icon={FileSearch}>
          <SeverityBadge severity={event.severity} />
          <p className="mt-2 font-medium">{event.message || t.time.noMessage}</p>
          <dl className="mt-3 space-y-1 text-sm">
            <div><dt className="inline text-muted-foreground">{t.dashboard.time}: </dt><dd className="inline">{time.format(new Date(event.event_time))}</dd></div>
            <div><dt className="inline text-muted-foreground">{t.dashboard.asset}: </dt><dd className="inline font-mono">{event.hostname || "-"}</dd></div>
            <div><dt className="inline text-muted-foreground">{t.dashboard.sourceIp}: </dt><dd className="inline font-mono">{event.source_ip || "-"}</dd></div>
            <div><dt className="inline text-muted-foreground">{t.dashboard.source}: </dt><dd className="inline">{event.source_name}</dd></div>
          </dl>
        </Panel>
      )}
    </div>
  );
}

export default function NewIncidentPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="incidents"><Content searchParams={searchParams} /></AppShell>
    </Suspense>
  );
}
