/**
 * @mulverse/ms-pqv-mobile — Standalone React Native / Expo bridge for MS-PQV v1 (`ms-pqv-ffi`).
 *
 * Bridges directly to the UniFFI-generated native Kotlin (`ms_pqv_ffi.kt`) and
 * Swift (`ms_pqv_ffi.swift`) bindings compiled from `packages/ms-pqv/rust/crates/ms-pqv-ffi`.
 *
 * Zero dependencies on Mulverse Safe application packages.
 */

export type FfiPolicyProfile = "standard" | "high_assurance" | "mulverse_vault";

export interface NativeMsPqvModule {
  kemGenerate(family: number): Promise<{
    publicBlobB64: string;
    secretBlobB64: string;
    recipientIdB64: string;
  }>;
  sealKem(
    recipientMqk1B64: string,
    plaintextB64: string,
    aadB64: string,
    suiteId: number,
    bucketPadding: boolean,
  ): Promise<string>;
  openKem(
    secretMqd1B64: string,
    envelopeB64: string,
    aadB64: string,
    policy: FfiPolicyProfile,
  ): Promise<string>;
  sealSym(
    symKeyB64: string,
    keyIdB64: string,
    plaintextB64: string,
    aadB64: string,
    suiteId: number,
    bucketPadding: boolean,
  ): Promise<string>;
  openSym(
    symKeyB64: string,
    envelopeB64: string,
    expectedKeyIdB64: string | null,
    aadB64: string,
    policy: FfiPolicyProfile,
  ): Promise<string>;
  sigGenerate(suiteId: number): Promise<{
    signingBlobB64: string;
    verificationBlobB64: string;
    keyIdB64: string;
  }>;
  sigSign(
    mqs1B64: string,
    payloadB64: string,
    domainPurpose: string,
    notBefore: number | null,
    expiresAt: number | null,
    nonceB64: string | null,
    counter: number | null,
  ): Promise<string>;
  sigVerify(
    mqv1B64: string,
    signatureB64: string,
    payloadB64: string,
    options: {
      expectedDomain: string;
      nowUnix?: number | null;
      maxClockSkewSecs?: number;
      requireTimeBounds?: boolean;
      expectedNonceB64?: string | null;
      minCounter?: number | null;
    },
    policy: FfiPolicyProfile,
  ): Promise<{
    suiteId: number;
    keyIdB64: string;
    domainPurpose: string;
    counter: number | null;
  }>;
  sealPortable(
    passwordUtf8: string,
    plaintextB64: string,
    askB64: string | null,
    aadB64: string,
    options: {
      suiteId: number;
      memoryKib: number;
      timeCost: number;
      parallelism: number;
      bucketPadding: boolean;
    },
  ): Promise<string>;
  openPortable(
    passwordUtf8: string,
    blobB64: string,
    askB64: string | null,
    aadB64: string,
    policy: FfiPolicyProfile,
  ): Promise<string>;
  sealFileSym(
    symKeyB64: string,
    keyIdB64: string,
    srcPath: string,
    dstPath: string,
    aadB64: string,
    suiteId: number,
    chunkSize: number,
  ): Promise<number>;
  openFileSymTransactional(
    symKeyB64: string,
    srcPath: string,
    destPath: string,
    expectedKeyIdB64: string | null,
    aadB64: string,
    policy: FfiPolicyProfile,
  ): Promise<number>;
  shamirSplit(
    secretB64: string,
    threshold: number,
    totalShares: number,
  ): Promise<
    Array<{
      index: number;
      mqh1BlobB64: string;
      commitmentB64: string;
      printableCode: string;
    }>
  >;
  shamirCombineCodes(codes: string[]): Promise<string>;
  shamirShareCommitment(mqh1BlobB64: string): Promise<string>;
  deriveVaultKeys(
    vaultIdB64: string,
    keyVersion: number,
    vaultRootKeyB64: string,
    sigSuiteId: number,
    kemFamily: number,
  ): Promise<{
    vaultItemKeyB64: string;
    vaultItemKeyIdB64: string;
    vaultStreamKeyB64: string;
    identitySigningBlobB64: string;
    identityVerificationBlobB64: string;
    userKemSecretBlobB64: string;
    userKemPublicBlobB64: string;
  }>;
  sealVaultPayload(
    itemKeyB64: string,
    streamKeyB64: string,
    keyIdB64: string,
    plaintextB64: string,
    aadB64: string,
  ): Promise<string>;
  openVaultPayload(
    itemKeyB64: string,
    streamKeyB64: string,
    blobB64: string,
    expectedKeyIdB64: string | null,
    aadB64: string,
    policy: FfiPolicyProfile,
  ): Promise<string>;
}

/**
 * Resolve the registered Expo/React Native native module (`MsPqvNative`) if
 * linked in the current dev-client or production native binary; returns `null`
 * in Expo Go / Web / Jest without native linking.
 */
export function getOptionalNativeMsPqvModule(): NativeMsPqvModule | null {
  try {
    const g = globalThis as unknown as {
      expo?: { modules?: Record<string, NativeMsPqvModule | undefined> };
    };
    if (g.expo?.modules?.MsPqvNative) {
      return g.expo.modules.MsPqvNative;
    }
    // Expo SDK 52+ / 58 autolinked native module lookup via expo-modules-core.
    const req = (globalThis as unknown as { require?: (id: string) => unknown })
      .require;
    if (typeof req === "function") {
      const core = req("expo-modules-core") as {
        requireOptionalNativeModule?: (
          name: string,
        ) => NativeMsPqvModule | null;
      };
      if (typeof core?.requireOptionalNativeModule === "function") {
        return core.requireOptionalNativeModule("MsPqvNative") ?? null;
      }
    }
    return null;
  } catch {
    return null;
  }
}
