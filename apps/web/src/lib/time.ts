import type { Dict } from "@/lib/i18n/dictionaries";

/** "x mnt lalu" untuk waktu ISO; tanggal penuh bila lebih dari sehari. */
export function ago(iso: string | null, t: Dict) {
  if (!iso) return t.time.never;
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return t.time.secondsAgo(s);
  if (s < 3600) return t.time.minutesAgo(Math.floor(s / 60));
  if (s < 86_400) return t.time.hoursAgo(Math.floor(s / 3600));
  return new Intl.DateTimeFormat(t.localeTag, { timeZone: "Asia/Jakarta", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(iso));
}

/** Data dianggap segar bila masuk dalam windowMs terakhir. */
export const isFresh = (iso: string | null, windowMs: number) => !!iso && Date.now() - new Date(iso).getTime() < windowMs;
