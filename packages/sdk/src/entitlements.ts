import type { OrganizationEntitlementsDto } from "./gen/types.gen.js";

export type SafeModuleId =
  | "core"
  | "network_zeek"
  | "packet_capture"
  | "threat_hunting"
  | "mobile_shield"
  | "ai_risk";

/**
 * Check whether a module is both compiled into the active server
 * and enabled for the current organization.
 */
export function isModuleEnabled(
  entitlements: OrganizationEntitlementsDto | null | undefined,
  moduleId: SafeModuleId,
): boolean {
  if (moduleId === "core") {
    return true;
  }
  if (
    !entitlements ||
    !Array.isArray(entitlements.compiled_modules) ||
    !Array.isArray(entitlements.enabled_modules)
  ) {
    return false;
  }
  const isCompiled = entitlements.compiled_modules.some(
    (m) => m.id === moduleId,
  );
  if (!isCompiled) {
    return false;
  }
  return entitlements.enabled_modules.includes(moduleId);
}

/**
 * Return the list of active module IDs for UI navigation filtering.
 */
export function getEnabledModuleIds(
  entitlements: OrganizationEntitlementsDto | null | undefined,
): SafeModuleId[] {
  if (
    !entitlements ||
    !Array.isArray(entitlements.compiled_modules) ||
    !Array.isArray(entitlements.enabled_modules)
  ) {
    return ["core"];
  }
  const compiledIds = new Set(entitlements.compiled_modules.map((m) => m.id));
  const active = entitlements.enabled_modules.filter(
    (id): id is SafeModuleId => compiledIds.has(id),
  );
  if (!active.includes("core")) {
    active.unshift("core");
  }
  return active;
}
