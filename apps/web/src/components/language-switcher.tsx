"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { LOCALE_COOKIE, locales, type Locale } from "@/lib/i18n/dictionaries";
import { useLocale, useT } from "@/lib/i18n/client";

const names: Record<Locale, string> = { id: "Bahasa Indonesia", en: "English" };

function saveLocale(l: Locale) {
  // Preferensi tampilan saja, bukan data sensitif.
  document.cookie = `${LOCALE_COOKIE}=${l}; path=/; max-age=31536000; samesite=lax${location.protocol === "https:" ? "; secure" : ""}`;
}

export function LanguageSwitcher({ variant = "header" }: { variant?: "header" | "card" }) {
  const t = useT();
  const current = useLocale();
  const router = useRouter();
  const [pending, start] = useTransition();
  const choose = (l: Locale) => {
    saveLocale(l);
    start(() => router.refresh());
  };
  const header = variant === "header";
  return (
    <div role="group" aria-label={t.common.language} aria-busy={pending}
      className={header ? "flex rounded-lg border border-white/10 bg-white/5 p-0.5" : "flex flex-wrap gap-2"}>
      {locales.map((l) => {
        const active = l === current;
        return (
          <button key={l} type="button" lang={l} aria-pressed={active} title={names[l]} onClick={() => choose(l)}
            className={header
              ? `h-7 rounded-md px-2 text-xs font-semibold ${active ? "bg-primary text-primary-foreground" : "text-white/70 hover:text-white"}`
              : `rounded-lg border px-3 py-1.5 text-sm ${active ? "border-primary bg-primary font-medium text-primary-foreground" : "hover:border-primary/50"}`}>
            {header ? l.toUpperCase() : names[l]}
          </button>
        );
      })}
    </div>
  );
}
