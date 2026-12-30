import {
  getLocale,
  getTextDirection,
  locales,
  setLocale,
} from "#lib/paraglide/runtime";

export type AppLocale = (typeof locales)[number];

export const localeState = $state({
  locale: getLocale() as AppLocale,
  revision: 0,
});

export async function changeAppLocale(locale: AppLocale): Promise<void> {
  await setLocale(locale, { reload: false });
  localeState.locale = locale;
  localeState.revision += 1;
}

export function currentTextDirection(): "rtl" | "ltr" {
  return getTextDirection(localeState.locale);
}
