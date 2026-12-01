"use client";

import { Monitor, Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { useT } from "@/lib/i18n/client";
import { useMounted } from "@/lib/use-mounted";

const options = [
  { value: "light", label: "light" as const, icon: Sun },
  { value: "dark", label: "dark" as const, icon: Moon },
  { value: "system", label: "system" as const, icon: Monitor },
];

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  const mounted = useMounted();
  const t = useT();
  return (
    <div role="group" aria-label={t.theme.mode} className="flex rounded-lg border border-white/10 bg-white/5 p-0.5">
      {options.map(({ value, label, icon: Icon }) => {
        const active = mounted && theme === value;
        return (
          <button key={value} type="button" title={t.theme[label]} aria-label={t.theme[label]} aria-pressed={active} onClick={() => setTheme(value)}
            className={`grid size-7 place-items-center rounded-md ${active ? "bg-primary text-primary-foreground" : "text-white/70 hover:text-white"}`}>
            <Icon className="size-3.5" aria-hidden="true" />
          </button>
        );
      })}
    </div>
  );
}
