import { Bot, MessageSquare, Plus } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { unstable_rethrow } from "next/navigation";
import { Suspense } from "react";
import { AIChat, type ChatEntry } from "@/components/ai-chat";
import { AISettingsButton } from "@/components/ai-settings";
import { AppShell, PageLoading } from "@/components/app-shell";
import { EmptyState } from "@/components/dashboard/parts";
import { TenantSwitcher } from "@/components/tenant-switcher";
import { getT } from "@/lib/i18n/server";
import { auditView, requireTenant } from "@/lib/server/access";
import { aiConversation, aiOverview } from "@/lib/server/ai";
import { CoreError } from "@/lib/server/core";

export const metadata: Metadata = { title: "AI SOC · COREVIA SOC" };
type Params = Promise<Record<string, string | string[] | undefined>>;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

async function Content({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { session, tenant } = await requireTenant(params.tenant);
  const { t } = await getT();
  const a = t.ai;
  if (!tenant) return <EmptyState text={t.common.noTenant} />;
  await auditView(session.userId, tenant.id, "ai.view");

  const o = await aiOverview(tenant.id);
  const s = o.settings;
  const convId = typeof params.c === "string" && UUID.test(params.c) ? params.c : undefined;
  const conv = convId ? await aiConversation(tenant.id, convId).catch((e) => {
    unstable_rethrow(e);
    if (e instanceof CoreError && e.status === 404) return null;
    throw e;
  }) : null;
  const initial: ChatEntry[] = (conv?.messages ?? []).map((m) => ({
    question: m.question, answer: m.answer, steps: m.steps, status: m.status, model: m.model, usage: m.usage,
  }));
  const date = new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });

  return (
    <>
      {!s?.enabled ? (
        <div className="rounded-2xl border bg-card p-8 text-center">
          <span className="mx-auto grid size-12 place-items-center rounded-2xl bg-primary/12 text-primary"><Bot className="size-6" aria-hidden="true" /></span>
          <p className="mt-4 font-medium">{a.disabled}</p>
          <p className="mt-1 text-sm text-muted-foreground">{o.can_manage ? a.settingsDesc : a.disabledHint}</p>
          {!o.secret_ready && <p className="mt-3 text-sm text-destructive">{a.errors.secret_key_missing}</p>}
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[260px_1fr]">
          <aside className="space-y-2">
            <Link href={`/ai?tenant=${tenant.id}`} className="flex items-center gap-2 rounded-xl border bg-card px-3 py-2 text-sm font-medium hover:border-primary">
              <Plus className="size-4" aria-hidden="true" />{a.newChat}
            </Link>
            <nav aria-label={a.history} className="rounded-xl border bg-card p-2">
              <p className="px-2 pt-1 pb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">{a.history}</p>
              {o.conversations.length === 0 ? <p className="px-2 pb-2 text-sm text-muted-foreground">{a.noHistory}</p> : (
                <ul className="max-h-[55dvh] space-y-0.5 overflow-y-auto">
                  {o.conversations.map((c) => (
                    <li key={c.id}>
                      <Link href={`/ai?tenant=${tenant.id}&c=${c.id}`} aria-current={c.id === convId ? "page" : undefined}
                        className={`flex gap-2 rounded-lg px-2 py-1.5 text-sm ${c.id === convId ? "bg-primary/10 font-medium" : "hover:bg-muted"}`}>
                        <MessageSquare className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                        <span className="min-w-0">
                          <span className="block truncate">{c.title}</span>
                          <span className="text-[11px] text-muted-foreground">{date.format(new Date(c.updated_at))}</span>
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </nav>
          </aside>
          {/* key: ganti percakapan = state chat baru */}
          <AIChat key={convId ?? "new"} tenantId={tenant.id} conversationId={conv ? convId : undefined} initial={initial}
            quota={{ used: o.used_today, limit: s.daily_limit }} />
        </div>
      )}
    </>
  );
}

/** Kanan judul halaman: tenant, model aktif, lalu tombol Pengaturan AI (hanya Tenant Admin / Platform Admin). */
async function HeaderActions({ searchParams }: { searchParams: Params }) {
  const params = await searchParams;
  const { tenants, tenant } = await requireTenant(params.tenant);
  if (!tenant) return null;
  const { t } = await getT();
  const a = t.ai;
  const o = await aiOverview(tenant.id).catch((e) => {
    unstable_rethrow(e);
    return null;
  });
  const s = o?.settings;
  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <TenantSwitcher tenants={tenants} value={tenant.id} />
      <span className="flex items-center gap-1.5 rounded-xl border bg-card px-3 py-1.5 text-sm">
        <Bot className="size-4 text-muted-foreground" aria-hidden="true" />
        {s?.enabled ? a.current(a.providers[s.provider] ?? s.provider, s.model) : a.off}
      </span>
      {o?.can_manage && <AISettingsButton tenantId={tenant.id} providers={o.providers} current={o.settings} />}
    </div>
  );
}

export default function AIPage({ searchParams }: { searchParams: Params }) {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="ai" actions={<Suspense fallback={null}><HeaderActions searchParams={searchParams} /></Suspense>}>
        <Content searchParams={searchParams} />
      </AppShell>
    </Suspense>
  );
}
