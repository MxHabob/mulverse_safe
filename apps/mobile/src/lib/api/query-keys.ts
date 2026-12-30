/**
 * @module @safe/mobile-api/query-keys
 *
 * Centralized, type-safe query key factory for TanStack Query across Mulverse Safe Mobile.
 */

export const queryKeys = {
  // ── Auth & IAM ──────────────────────────────────────────────
  auth: {
    all: ["auth"] as const,
    session: () => [...queryKeys.auth.all, "session"] as const,
    me: () => [...queryKeys.auth.all, "me"] as const,
    organizations: () => [...queryKeys.auth.all, "organizations"] as const,
  },

  // ── Mobile Shield & Rules ───────────────────────────────────
  mobile: {
    all: ["mobile"] as const,
    rules: () => [...queryKeys.mobile.all, "rules", "latest"] as const,
    scam: (hash: string) => [...queryKeys.mobile.all, "scam", hash] as const,
    feedback: () => [...queryKeys.mobile.all, "feedback"] as const,
  },

  // ── Zero-Knowledge Vault ────────────────────────────────────
  vault: {
    all: ["vault"] as const,
    items: (userId: string) =>
      [...queryKeys.vault.all, "items", userId] as const,
    totp: () => [...queryKeys.vault.all, "totp"] as const,
    credentials: () => [...queryKeys.vault.all, "credentials"] as const,
    notes: () => [...queryKeys.vault.all, "notes"] as const,
  },

  // ── Licensing & Entitlements ────────────────────────────────
  entitlements: {
    all: ["entitlements"] as const,
    current: () => [...queryKeys.entitlements.all, "current"] as const,
    licenseState: () =>
      [...queryKeys.entitlements.all, "licenseState"] as const,
  },

  // ── Notifications & Alerts ──────────────────────────────────
  notifications: {
    all: ["notifications"] as const,
    list: () => [...queryKeys.notifications.all, "list"] as const,
  },

  // ── System & Health ─────────────────────────────────────────
  system: {
    all: ["system"] as const,
    health: () => [...queryKeys.system.all, "health"] as const,
  },
} as const;
