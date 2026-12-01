import "server-only";
import { cookies } from "next/headers";
import { dictionaries, isLocale, LOCALE_COOKIE, type Locale } from "./dictionaries";

export async function getT() {
  const value = (await cookies()).get(LOCALE_COOKIE)?.value;
  const locale: Locale = isLocale(value) ? value : "en";
  return { locale, t: dictionaries[locale] };
}
