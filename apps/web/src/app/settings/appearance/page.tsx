import { Languages, Palette, Type } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { AppShell, PageLoading } from "@/components/app-shell";
import { Panel } from "@/components/dashboard/parts";
import { LanguageSwitcher } from "@/components/language-switcher";
import { ThemeSwitcher } from "@/components/theme-switcher";
import { getT } from "@/lib/i18n/server";

export const metadata: Metadata = { title: "Appearance · COREVIA SOC" };
const colors = ["var(--background)", "var(--card)", "var(--sidebar)", "var(--primary)", "var(--secondary)", "var(--border)"];

async function Content() {
  const { t } = await getT();
  const a = t.appearance;
  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Panel title={a.language} icon={Languages} description={a.languageDesc}><LanguageSwitcher variant="card" /></Panel>
      <Panel title={a.mode} icon={Palette} description={a.modeDesc}><ThemeSwitcher /></Panel>
      <Panel title={a.palette} icon={Palette}>
        <ul className="grid grid-cols-3 gap-3">
          {colors.map((color, i) => (
            <li key={color} className="text-xs">
              <span className="block h-12 rounded-xl border" style={{ background: color }} />
              <span className="mt-1 block text-muted-foreground">{a.swatches[i]}</span>
            </li>
          ))}
        </ul>
      </Panel>
      <Panel title={a.typography} icon={Type}>
        <p className="font-heading text-3xl">{a.fonts[0]}</p>
        <p className="mt-2">{a.fonts[1]}</p>
        <p className="mt-2 font-mono text-sm">{a.fonts[2]}</p>
      </Panel>
    </div>
  );
}

export default function AppearancePage() {
  return (
    <Suspense fallback={<PageLoading />}>
      <AppShell page="appearance"><Content /></AppShell>
    </Suspense>
  );
}
