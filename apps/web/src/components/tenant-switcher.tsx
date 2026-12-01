"use client";

import { Building2 } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { useT } from "@/lib/i18n/client";

export function TenantSwitcher({ tenants, value, allLabel }: {
  tenants: { id: string; name: string }[]; value: string; allLabel?: string;
}) {
  const router = useRouter();
  const path = usePathname();
  const t = useT();
  return (
    <label className="flex items-center gap-2 rounded-xl border bg-card px-3 py-1.5 text-sm">
      <Building2 className="size-4 text-muted-foreground" aria-hidden="true" />
      <span className="sr-only">{t.common.tenant}</span>
      <select value={value} className="bg-transparent font-medium focus:outline-none"
        onChange={(e) => {
          const params = new URLSearchParams(window.location.search);
          if (e.target.value) params.set("tenant", e.target.value);
          else params.delete("tenant");
          params.delete("page");
          router.push(`${path}?${params}`);
        }}>
        {allLabel && <option value="">{allLabel}</option>}
        {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
      </select>
    </label>
  );
}
