import { CircleAlert, RotateCcw } from "lucide-react";
import Link from "next/link";
import { Suspense } from "react";
import { buttonVariants } from "@/components/ui/button";
import { I18nProvider } from "@/lib/i18n/client";
import { getT } from "@/lib/i18n/server";

// Hanya tampil saat login gagal (/login?error=1); /login biasa diarahkan ke form Keycloak (next.config.ts).
// Gaya disamakan dengan tema Keycloak di deploy/dev/keycloak-theme/corevia.

function Mark() {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className="size-[34px] shrink-0">
      <rect x="1" y="1" width="30" height="30" rx="8" fill="#F4511E" />
      <path d="M21.5 11.2a7 7 0 1 0 0 9.6" fill="none" stroke="#241A15" strokeWidth="3.2" strokeLinecap="round" />
      <rect x="19.2" y="14.4" width="3.2" height="3.2" rx=".8" fill="#241A15" />
    </svg>
  );
}

function Wordmark({ className = "" }: { className?: string }) {
  return (
    <div className={`flex items-center gap-3 ${className}`}>
      <Mark />
      <span className="whitespace-nowrap text-[15px] font-semibold tracking-[0.14em]">
        COREVIA <span className="text-primary">SOC</span>
      </span>
    </div>
  );
}

async function Content() {
  const { locale, t } = await getT();
  return (
    <I18nProvider locale={locale}>
      <div className="grid min-h-dvh lg:grid-cols-[minmax(420px,46%)_1fr]">
        <aside className="relative isolate hidden flex-col justify-between overflow-hidden border-r border-white/5 bg-header px-14 py-11 text-[#F2EBE1] lg:flex">
          <div aria-hidden="true" className="absolute inset-0 -z-10 bg-[linear-gradient(rgb(242_235_225/.045)_1px,transparent_1px),linear-gradient(90deg,rgb(242_235_225/.045)_1px,transparent_1px)] bg-size-[48px_48px] mask-[radial-gradient(120%_90%_at_0%_100%,#000_30%,transparent_85%)]" />
          <div aria-hidden="true" className="absolute -bottom-64 -left-44 -z-20 size-[620px] rounded-full bg-[radial-gradient(circle,rgb(244_81_30/.38),rgb(185_103_50/.12)_45%,transparent_70%)]" />
          <Wordmark />
          <div className="max-w-[470px]">
            <p className="mb-4 text-xs font-semibold uppercase tracking-[0.16em] text-[#FF8A63]">Security Operations Center</p>
            <p className="font-heading text-[clamp(34px,3.4vw,48px)] font-semibold leading-[1.12] text-balance">{t.login.headline}</p>
            <p className="mt-5 text-[#B3A699]">{t.shell.tagline.join(" ")}</p>
          </div>
          <span />
        </aside>

        <main className="flex flex-col items-center justify-center bg-background px-4 py-8">
          <Wordmark className="mb-8 self-start lg:hidden" />
          <section className="w-full max-w-[420px] rounded-[18px] border bg-card p-9 shadow-[0_1px_2px_rgb(36_26_21/.04),0_18px_48px_-20px_rgb(36_26_21/.22)] max-lg:px-6">
            <h1 className="font-heading text-3xl font-semibold">{t.login.errorTitle}</h1>
            <div className="mt-3.5 h-[3px] w-9 rounded-full bg-primary" />
            <p role="alert" className="mt-6 flex gap-3 rounded-[10px] border border-[#C2361B]/40 bg-[#C2361B]/8 p-3.5 text-sm">
              <CircleAlert className="mt-0.5 size-4 shrink-0 text-[#C2361B] dark:text-[#FF8A63]" aria-hidden="true" />
              {t.login.failed}
            </p>
            <a href="/auth/login" className={buttonVariants({ size: "lg", className: "mt-6 h-[46px] w-full gap-2 rounded-[10px] text-[15px]" })}>
              <RotateCcw className="size-4" aria-hidden="true" />
              {t.login.retry}
            </a>
            <Link href="/settings/appearance" className="mt-5 inline-block text-sm text-link underline-offset-4 hover:underline">{t.login.appearance}</Link>
          </section>
          <p className="mt-5 text-center text-[12.5px] text-muted-foreground">{t.login.legal}</p>
        </main>
      </div>
    </I18nProvider>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <Content />
    </Suspense>
  );
}
