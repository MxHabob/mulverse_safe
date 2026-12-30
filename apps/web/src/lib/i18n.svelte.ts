import * as m from "#lib/paraglide/messages";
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

type MessageKey = {
  [K in keyof typeof m]: (typeof m)[K] extends (...args: never[]) => string
    ? K
    : never;
}[keyof typeof m];

/**
 * Shared reactive localization helper backed by @safe/i18n packs.
 * Reads `localeState.revision` so Svelte 5 templates update automatically on locale switch.
 */
export function l<K extends MessageKey>(
  key: K,
  inputs?: Record<string, unknown>,
): string {
  void localeState.revision;
  const fn = m[key] as unknown as (args?: Record<string, unknown>) => string;
  return fn(inputs);
}

export { m };
