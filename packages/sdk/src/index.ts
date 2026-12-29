/**
 * @module @safe/sdk
 *
 * Generated SDK client and canonical DTO types for Mulverse Safe.
 */

export * from "./gen/index.js";
export {
  createSafeClient,
  unwrap,
  SafeSdkError,
  type AuthRecoveryContext,
  type SafeClientOptions,
  type SafeClient,
  type ClientOptions,
} from "./create-client.js";
export {
  type SafeModuleId,
  isModuleEnabled,
  getEnabledModuleIds,
} from "./entitlements.js";
