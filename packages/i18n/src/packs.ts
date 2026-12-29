import type { LanguagePack, LanguagePackManifest, MessageTree } from "./types";

export const PACK_DOMAINS = [
  "common",
  "settings",
  "safe",
] as const;

export type PackDomain = (typeof PACK_DOMAINS)[number];
export type BuiltinLocale = "ar" | "en";

const domainLoaders: Record<
  BuiltinLocale,
  Record<PackDomain, () => Promise<Record<string, string>>>
> = {
  ar: {
    common: () => import("../packs/ar/common.json").then((m) => m.default),
    settings: () => import("../packs/ar/settings.json").then((m) => m.default),
    safe: () => import("../packs/ar/safe.json").then((m) => m.default),
  },
  en: {
    common: () => import("../packs/en/common.json").then((m) => m.default),
    settings: () => import("../packs/en/settings.json").then((m) => m.default),
    safe: () => import("../packs/en/safe.json").then((m) => m.default),
  },
};

/** Lazy-load a single domain pack on demand (code-split chunk). */
export async function loadDomainPack(
  locale: BuiltinLocale,
  domain: PackDomain,
): Promise<Record<string, string>> {
  return domainLoaders[locale][domain]();
}

/** Lazy-load a complete built-in LanguagePack by merging its domain chunks. */
export async function loadBuiltinLanguagePack(
  locale: BuiltinLocale,
): Promise<LanguagePack> {
  const manifestMod =
    locale === "en"
      ? await import("../packs/en/manifest.json")
      : await import("../packs/ar/manifest.json");
  const manifest = manifestMod.default as LanguagePackManifest;

  const chunks = await Promise.all(
    PACK_DOMAINS.map((domain) => loadDomainPack(locale, domain)),
  );
  const messages: MessageTree = {};
  for (const chunk of chunks) {
    Object.assign(messages, chunk);
  }

  return { manifest, messages };
}
