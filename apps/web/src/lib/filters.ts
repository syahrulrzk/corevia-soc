import { severities } from "@/components/dashboard/types";

export const explorerRanges = { "1h": "1 jam", "24h": "24 jam", "7d": "7 hari", "30d": "30 hari" } as const;
export const PAGE_SIZE = 50;
export const MAX_PAGE = 200; // batas jendela OpenSearch: 10.000 hasil

export const textFilters = ["q", "source", "host", "ip", "category", "tactic"] as const;
export type Filters = Record<(typeof textFilters)[number], string> & {
  range: keyof typeof explorerRanges; severity: string; page: number;
};

/** Semua input URL dinormalisasi di sini: tipe, panjang, dan daftar nilai yang diizinkan. */
export function parseFilters(params: Record<string, string | string[] | undefined>): Filters {
  const one = (k: string) => (typeof params[k] === "string" ? (params[k] as string).trim().slice(0, 200) : "");
  const range = one("range");
  const severity = one("severity");
  const page = Number(one("page"));
  return {
    ...(Object.fromEntries(textFilters.map((k) => [k, one(k)])) as Record<(typeof textFilters)[number], string>),
    range: Object.hasOwn(explorerRanges, range) ? (range as Filters["range"]) : "24h",
    severity: (severities as readonly string[]).includes(severity) ? severity : "",
    page: Number.isInteger(page) && page >= 1 && page <= MAX_PAGE ? page : 1,
  };
}

export function explorerHref(tenant: string, filters: Partial<Filters>) {
  const query = new URLSearchParams({ tenant });
  for (const [key, value] of Object.entries(filters)) if (value) query.set(key, String(value));
  return `/explorer?${query}`;
}
