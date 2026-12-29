import type { SafeRole } from "./types";

export function isSecurityAnalyst(role?: SafeRole | string | null): boolean {
  return role === "admin" || role === "analyst";
}
