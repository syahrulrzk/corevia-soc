import { LogOut, Search, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { I18nProvider } from "@/lib/i18n/client";
import type { Dict } from "@/lib/i18n/dictionaries";
import { getT } from "@/lib/i18n/server";
import { requireSession } from "@/lib/server/access";
import { LanguageSwitcher } from "./language-switcher";
import { SideNav } from "./side-nav";
import { ThemeToggle } from "./theme-toggle";

/** Kerangka halaman yang butuh login. Wajib dibungkus <Suspense>. */
export async function AppShell({ page, actions, children }: {
  page: keyof Dict["pages"]; actions?: React.ReactNode; children: React.ReactNode;
}) {
  const session = await requireSession();
  const { locale, t } = await getT();
  const { title, description } = t.pages[page];
  const initials = session.username.slice(0, 2).toUpperCase();

  return (
    <I18nProvider locale={locale}>
    <div className="flex min-h-screen w-full">
      <aside className="sticky top-0 hidden print:hidden h-screen w-64 shrink-0 flex-col overflow-y-auto bg-sidebar text-sidebar-foreground lg:flex">
        <Link href="/overview" className="flex items-center gap-3 px-5 pt-5 pb-6">
          <span className="grid size-9 place-items-center rounded-xl bg-sidebar-primary text-sidebar-primary-foreground shadow-lg shadow-black/30">
            <ShieldCheck className="size-5" aria-hidden="true" />
          </span>
          <span>
            <span className="font-heading block text-lg leading-tight font-semibold">COREVIA</span>
            <span className="block text-[10px] tracking-[0.16em] whitespace-nowrap text-sidebar-foreground/55 uppercase">{t.shell.subtitle}</span>
          </span>
        </Link>
        <SideNav />
        <div className="mt-auto border-t border-sidebar-border px-5 py-4 text-xs text-sidebar-foreground/50">
          {t.shell.tagline[0]}<br />{t.shell.tagline[1]}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex print:hidden items-center gap-3 border-b border-black/20 bg-header px-4 py-2.5 text-[#F2EBE1] lg:px-6">
          <form action="/explorer" role="search" className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-white/45" aria-hidden="true" />
            <input name="q" maxLength={200} aria-label={t.shell.searchLabel} placeholder={t.shell.searchPlaceholder}
              className="w-full rounded-lg border border-white/10 bg-white/5 py-1.5 pr-3 pl-9 text-sm placeholder:text-white/40 focus:border-primary focus:outline-none" />
          </form>
          <span className="ml-auto hidden rounded-md border border-primary/60 px-2 py-0.5 text-[11px] font-semibold tracking-wide text-primary sm:inline">DEV</span>
          <LanguageSwitcher />
          <ThemeToggle />
          <span className="flex items-center gap-2">
            <span aria-hidden="true" className="grid size-8 place-items-center rounded-full bg-secondary text-xs font-semibold text-[#171513]">{initials}</span>
            <span className="hidden max-w-48 truncate text-sm md:inline">{session.username}</span>
          </span>
          <form method="post" action="/auth/logout">
            <button type="submit" title={t.common.logout} aria-label={t.common.logout} className="grid size-8 place-items-center rounded-lg text-white/70 hover:bg-white/10 hover:text-white">
              <LogOut className="size-4" aria-hidden="true" />
            </button>
          </form>
        </header>
        <div className="border-b border-sidebar-border bg-sidebar lg:hidden print:hidden"><SideNav compact /></div>

        <main className="flex-1 space-y-5 p-4 lg:p-6">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h1 className="font-heading text-3xl font-semibold tracking-tight">{title}</h1>
              {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
            </div>
            {actions}
          </div>
          {children}
        </main>
      </div>
    </div>
    </I18nProvider>
  );
}

export function PageLoading() {
  return (
    <div className="flex min-h-screen w-full" aria-busy="true">
      <div className="hidden w-64 shrink-0 bg-sidebar lg:block" />
      <div className="flex-1">
        <div className="h-13 bg-header" />
        <div className="space-y-4 p-6">
          <div className="h-8 w-64 animate-pulse rounded-lg bg-muted" />
          <div className="grid gap-3 md:grid-cols-3">{[0, 1, 2].map((i) => <div key={i} className="h-28 animate-pulse rounded-2xl bg-muted" />)}</div>
          <div className="h-72 animate-pulse rounded-2xl bg-muted" />
        </div>
      </div>
    </div>
  );
}
