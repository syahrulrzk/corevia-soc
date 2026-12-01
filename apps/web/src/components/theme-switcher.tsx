"use client";

import { useTheme } from "next-themes";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n/client";
import { useMounted } from "@/lib/use-mounted";

const options = [
  { value: "light", label: "light" as const },
  { value: "dark", label: "dark" as const },
  { value: "system", label: "system" as const },
];

export function ThemeSwitcher() {
  const { theme, setTheme } = useTheme();
  const mounted = useMounted();
  const t = useT();

  return (
    <div role="group" aria-label={t.theme.mode} className="flex gap-2">
      {options.map((o) => {
        const active = mounted && theme === o.value;
        return (
          <Button
            key={o.value}
            variant={active ? "default" : "outline"}
            aria-pressed={active}
            onClick={() => setTheme(o.value)}
          >
            {t.theme[o.label]}
          </Button>
        );
      })}
    </div>
  );
}
