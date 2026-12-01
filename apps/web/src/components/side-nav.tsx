"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useT } from "@/lib/i18n/client";
import type { Dict } from "@/lib/i18n/dictionaries";
import {
  BellRing, Bot, Building2, ChartColumn, ScanEye, FileSearch, FileText, Gauge, LayoutDashboard, Palette, Plug, Radar, ScrollText, Siren, Users,
  type LucideIcon,
} from "lucide-react";

type NavKey = Exclude<keyof Dict["nav"], "mainMenu">;
type Item = { label: NavKey; href: string; icon: LucideIcon; soon?: boolean };

const groups: { label: NavKey; items: Item[] }[] = [
  { label: "monitoring", items: [
    { label: "overview", href: "/overview", icon: LayoutDashboard },
    { label: "dashboard", href: "/dashboard", icon: Gauge },
    { label: "alerts", href: "/alerts", icon: BellRing },
    { label: "explorer", href: "/explorer", icon: FileSearch },
    { label: "analytics", href: "/analytics", icon: ChartColumn },
  ] },
  { label: "investigation", items: [
    { label: "ai", href: "/ai", icon: Bot },
    { label: "incidents", href: "/incidents", icon: Siren },
    { label: "threatIntel", href: "/threat-intel", icon: Radar },
  ] },
  { label: "management", items: [
    { label: "detections", href: "/detections", icon: ScanEye },
    { label: "integrations", href: "/integrations", icon: Plug },
    { label: "reports", href: "/reports", icon: FileText },
    { label: "audit", href: "/audit", icon: ScrollText },
  ] },
  { label: "settings", items: [
    { label: "users", href: "/settings/users", icon: Users },
    { label: "tenants", href: "/settings/tenants", icon: Building2 },
    { label: "appearance", href: "/settings/appearance", icon: Palette },
  ] },
];

export function SideNav({ compact = false }: { compact?: boolean }) {
  const path = usePathname();
  const t = useT();
  const items = groups.flatMap((g) => g.items);

  if (compact) {
    return (
      <nav aria-label={t.nav.mainMenu} className="flex gap-1 overflow-x-auto px-3 py-2">
        {items.map(({ label, href, icon: Icon }) => (
          <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
            className={`flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs ${path === href ? "bg-sidebar-primary text-sidebar-primary-foreground" : "text-sidebar-foreground/80"}`}>
            <Icon className="size-3.5" aria-hidden="true" />{t.nav[label]}
          </Link>
        ))}
      </nav>
    );
  }

  return (
    <nav aria-label={t.nav.mainMenu} className="space-y-5 px-3">
      {groups.map((g) => (
        <div key={g.label}>
          <p className="px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-sidebar-foreground/45">{t.nav[g.label]}</p>
          <ul className="space-y-0.5">
            {g.items.map(({ label, href, icon: Icon, soon }) => {
              const active = path === href;
              return (
                <li key={href}>
                  <Link href={href} aria-current={active ? "page" : undefined}
                    className={`group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors ${
                      active ? "bg-sidebar-accent font-medium text-sidebar-foreground" : "text-sidebar-foreground/75 hover:bg-sidebar-accent/60 hover:text-sidebar-foreground"}`}>
                    {active && <span aria-hidden="true" className="absolute inset-y-1.5 left-0 w-1 rounded-full bg-sidebar-primary" />}
                    <Icon className={`size-4 ${active ? "text-sidebar-primary" : ""}`} aria-hidden="true" />
                    <span className="flex-1">{t.nav[label]}</span>
                    {soon && <span className="rounded-md bg-sidebar-foreground/10 px-1.5 py-0.5 text-[10px] text-sidebar-foreground/60">{t.common.soon}</span>}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}
