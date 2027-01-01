/**
 * @mulverse/ms-pqv — TypeScript/WASM SDK for MS-PQV v1
 * (Mulverse Safe Post-Quantum Vault Protocol).
 *
 * Standalone, zero-dependency wrapper over the pure-Rust `#![forbid(unsafe_code)]`
 * `ms-pqv-wasm` WebAssembly module. Works in Web browsers, SvelteKit, Tauri,
 * MV3 Browser Extensions, Bun, and Node.js.
 *
 * Security & Memory Notes for WASM/JS callers:
 * - WebAssembly linear memory and JavaScript `Uint8Array`/string objects managed
 *   by the JS garbage collector cannot guarantee deterministic zeroization after
 *   values cross the WASM boundary. For high-assurance key storage, prefer native
 *   Rust (`ms-pqv`) or UniFFI mobile (`@mulverse/ms-pqv-mobile`).
 * - The WASM `sealStream*` / `openStream*` convenience wrappers operate on
 *   in-memory `Uint8Array` buffers; true `O(1)` (`~64 KiB` RAM) file streaming
 *   runs in native Rust (`ms-pqv` / `ms-pqv-ffi`).
 */

import initWasm, * as wasm from "../wasm-pkg/ms_pqv_wasm.js";

export type PolicyProfile = "standard" | "high_assurance" | "mulverse_vault";

export const KemFamily = {
  XWing: 0x01,
  CompositeMax: 0x02,
} as const;
export type KemFamilyValue = (typeof KemFamily)[keyof typeof KemFamily];

export const Suites = {
  // MQN1-KEM
  MQN1_XWING_AES256GCM: 0x0101,
  MQN1_XWING_XCHACHA20: 0x0102,
  MQN1_COMPOSITE1024_AES256GCM: 0x0103,
  MQN1_COMPOSITE1024_XCHACHA20: 0x0104,
  // MQN1-Sym
  MQN1_SYM_AES256GCM: 0x0201,
  MQN1_SYM_XCHACHA20: 0x0202,
  // MQG1 Mandatory Hybrid Signatures
  MQG1_ED25519_MLDSA65: 0x0301,
  MQG1_ED25519_MLDSA87: 0x0302,
  // MQP1 Password & Vault Key Hierarchy
  MQP1_PORTABLE_AES256GCM: 0x0401,
  MQP1_PORTABLE_XCHACHA20: 0x0402,
  MQP1_LOCAL_AES256GCM: 0x0403,
  MQP1_LOCAL_XCHACHA20: 0x0404,
  MQP1_RECOVERY_AES256GCM: 0x0405,
  MQP1_RECOVERY_XCHACHA20: 0x0406,
  // MQC1 Constant-Memory Streaming
  MQC1_XWING_AES256GCM: 0x0501,
  MQC1_XWING_XCHACHA20: 0x0502,
  MQC1_COMPOSITE1024_AES256GCM: 0x0503,
  MQC1_COMPOSITE1024_XCHACHA20: 0x0504,
  MQC1_SYM_AES256GCM: 0x0505,
  MQC1_SYM_XCHACHA20: 0x0506,
  // MQR1 Reserved (MUST reject)
  MQR1_RESERVED: 0xff01,
} as const;

export interface Argon2Profile {
  memoryKib: number;
  timeCost: number;
  parallelism: number;
}

export const Argon2Profiles = {
  MOBILE_STANDARD: { memoryKib: 19_456, timeCost: 2, parallelism: 1 },
  MOBILE_HIGH: { memoryKib: 32_768, timeCost: 3, parallelism: 1 },
  DESKTOP_STANDARD: { memoryKib: 65_536, timeCost: 3, parallelism: 1 },
} as const satisfies Record<string, Argon2Profile>;

export interface KemKeypair {
  publicBlob: Uint8Array;
  secretBlob: Uint8Array;
  recipientId: Uint8Array;
}

export interface SigningKeypair {
  signingBlob: Uint8Array;
  verificationBlob: Uint8Array;
  keyId: Uint8Array;
}

export interface EnvelopeInfo {
  mode: "kem" | "sym";
  suite_id: number;
  flags: number;
  bucket_padded: boolean;
  id_hex: string;
  header_len: number;
  ciphertext_len: number;
  total_len: number;
}

export interface SignOptions {
  domainPurpose: string;
  notBefore?: bigint | number;
  expiresAt?: bigint | number;
  nonce?: Uint8Array;
  counter?: bigint | number;
}

export interface VerifyContext {
  expectedDomain: string;
  nowUnix?: bigint | number;
  maxClockSkewSecs?: bigint | number;
  requireTimeBounds?: boolean;
  allowUncheckedTimeBounds?: boolean;
  expectedNonce?: Uint8Array;
  minCounter?: bigint | number;
}

export interface VerifiedMetadata {
  suite_id: number;
  key_id_hex: string;
  domain_purpose: string;
  not_before: number | null;
  expires_at: number | null;
  nonce_hex: string | null;
  counter: number | null;
}

export interface DerivedVaultKeys {
  vaultItemKey: Uint8Array;
  vaultItemKeyId: Uint8Array;
  vaultStreamKey: Uint8Array;
  identityMqs1: Uint8Array;
  identityMqv1: Uint8Array;
  userKemMqd1: Uint8Array;
  userKemMqk1: Uint8Array;
}

export interface ShamirShareEntry {
  index: number;
  mqh1Blob: Uint8Array;
  commitment: Uint8Array;
  printableCode: string;
}

let initPromise: Promise<void> | null = null;

function toBigIntOpt(v?: bigint | number): bigint | undefined {
  return v === undefined ? undefined : BigInt(v);
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Initialize the MS-PQV v1 WebAssembly runtime (idempotent).
 * In Bun/Node environments, automatically loads `ms_pqv_wasm_bg.wasm` from disk.
 */
export async function initMsPqv(
  wasmInput?: Parameters<typeof initWasm>[0],
): Promise<void> {
  if (!initPromise) {
    initPromise = (async () => {
      if (wasmInput !== undefined) {
        await initWasm({ module_or_path: wasmInput });
        return;
      }
      const wasmUrl = new URL(
        "../wasm-pkg/ms_pqv_wasm_bg.wasm",
        import.meta.url,
      );
      if (wasmUrl.protocol === "file:") {
        const fsSpec = "node:fs/promises";
        const fs = (await import(fsSpec)) as {
          readFile(url: URL): Promise<Uint8Array>;
        };
        const bytes = await fs.readFile(wasmUrl);
        await initWasm({ module_or_path: bytes });
      } else {
        await initWasm({ module_or_path: wasmUrl });
      }
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}

export function randomBytes(len: number): Uint8Array {
  return wasm.random_bytes(len);
}

export function kemGenerate(
  family: KemFamilyValue = KemFamily.XWing,
): KemKeypair {
  const handle = wasm.kem_generate(family);
  try {
    return {
      publicBlob: handle.public_blob,
      secretBlob: handle.secret_blob,
      recipientId: handle.recipient_id,
    };
  } finally {
    handle.free();
  }
}

export function kemPublicFromSecret(mqd1Blob: Uint8Array): Uint8Array {
  return wasm.kem_public_from_secret(mqd1Blob);
}

export function kemRecipientId(mqk1Blob: Uint8Array): Uint8Array {
  return wasm.kem_recipient_id(mqk1Blob);
}

export function sealKem(
  recipientMqk1: Uint8Array,
  plaintext: Uint8Array,
  options?: { aad?: Uint8Array; suiteId?: number; bucketPadding?: boolean },
): Uint8Array {
  return wasm.wasm_seal_kem(
    recipientMqk1,
    plaintext,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQN1_XWING_AES256GCM,
    options?.bucketPadding ?? false,
  );
}

export function openKem(
  secretMqd1: Uint8Array,
  envelope: Uint8Array,
  options?: { aad?: Uint8Array; policy?: PolicyProfile },
): Uint8Array {
  return wasm.wasm_open_kem(
    secretMqd1,
    envelope,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function sealSym(
  symKey: Uint8Array,
  keyId: Uint8Array,
  plaintext: Uint8Array,
  options?: { aad?: Uint8Array; suiteId?: number; bucketPadding?: boolean },
): Uint8Array {
  return wasm.wasm_seal_sym(
    symKey,
    keyId,
    plaintext,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQN1_SYM_AES256GCM,
    options?.bucketPadding ?? true,
  );
}

export function openSym(
  symKey: Uint8Array,
  envelope: Uint8Array,
  options?: {
    expectedKeyId?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  return wasm.wasm_open_sym(
    symKey,
    envelope,
    options?.expectedKeyId,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function inspectEnvelope(envelope: Uint8Array): EnvelopeInfo {
  return JSON.parse(wasm.wasm_inspect_envelope_json(envelope)) as EnvelopeInfo;
}

export function sigGenerate(
  suiteId: number = Suites.MQG1_ED25519_MLDSA65,
): SigningKeypair {
  const handle = wasm.sig_generate(suiteId);
  try {
    return {
      signingBlob: handle.signing_blob,
      verificationBlob: handle.verification_blob,
      keyId: handle.key_id,
    };
  } finally {
    handle.free();
  }
}

export function sigSign(
  mqs1Blob: Uint8Array,
  payload: Uint8Array,
  opts: SignOptions,
): Uint8Array {
  return wasm.wasm_sig_sign(
    mqs1Blob,
    payload,
    opts.domainPurpose,
    toBigIntOpt(opts.notBefore),
    toBigIntOpt(opts.expiresAt),
    opts.nonce,
    toBigIntOpt(opts.counter),
  );
}

export function sigVerify(
  mqv1Blob: Uint8Array,
  signature: Uint8Array,
  payload: Uint8Array,
  ctx: VerifyContext,
  policy: PolicyProfile = "standard",
): VerifiedMetadata {
  const raw = wasm.wasm_sig_verify_json(
    mqv1Blob,
    signature,
    payload,
    ctx.expectedDomain,
    toBigIntOpt(ctx.nowUnix),
    BigInt(ctx.maxClockSkewSecs ?? 0),
    ctx.requireTimeBounds ?? false,
    ctx.allowUncheckedTimeBounds ?? false,
    ctx.expectedNonce,
    toBigIntOpt(ctx.minCounter),
    policy,
  );
  return JSON.parse(raw) as VerifiedMetadata;
}

export function sealPortable(
  password: Uint8Array | string,
  plaintext: Uint8Array,
  options?: {
    accountSecretKey?: Uint8Array;
    aad?: Uint8Array;
    suiteId?: number;
    profile?: Argon2Profile;
    bucketPadding?: boolean;
  },
): Uint8Array {
  const pwBytes =
    typeof password === "string"
      ? new TextEncoder().encode(password)
      : password;
  const prof = options?.profile ?? Argon2Profiles.DESKTOP_STANDARD;
  return wasm.wasm_seal_portable(
    pwBytes,
    plaintext,
    options?.accountSecretKey,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQP1_PORTABLE_AES256GCM,
    prof.memoryKib,
    prof.timeCost,
    prof.parallelism,
    options?.bucketPadding ?? true,
  );
}

export function openPortable(
  password: Uint8Array | string,
  blob: Uint8Array,
  options?: {
    accountSecretKey?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  const pwBytes =
    typeof password === "string"
      ? new TextEncoder().encode(password)
      : password;
  return wasm.wasm_open_portable(
    pwBytes,
    blob,
    options?.accountSecretKey,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function sealDeviceLocal(
  devicePepper: Uint8Array,
  deviceId: Uint8Array,
  plaintext: Uint8Array,
  options?: {
    unlockSecret?: Uint8Array;
    aad?: Uint8Array;
    suiteId?: number;
    bucketPadding?: boolean;
  },
): Uint8Array {
  return wasm.wasm_seal_device_local(
    devicePepper,
    deviceId,
    plaintext,
    options?.unlockSecret,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQP1_LOCAL_AES256GCM,
    options?.bucketPadding ?? true,
  );
}

export function openDeviceLocal(
  devicePepper: Uint8Array,
  blob: Uint8Array,
  options?: {
    expectedDeviceId?: Uint8Array;
    unlockSecret?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  return wasm.wasm_open_device_local(
    devicePepper,
    blob,
    options?.expectedDeviceId,
    options?.unlockSecret,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function sealRecovery(
  recoverySecret: Uint8Array,
  recoveryId: Uint8Array,
  plaintext: Uint8Array,
  options?: { aad?: Uint8Array; suiteId?: number; bucketPadding?: boolean },
): Uint8Array {
  return wasm.wasm_seal_recovery(
    recoverySecret,
    recoveryId,
    plaintext,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQP1_RECOVERY_AES256GCM,
    options?.bucketPadding ?? true,
  );
}

export function openRecovery(
  recoverySecret: Uint8Array,
  blob: Uint8Array,
  options?: {
    expectedRecoveryId?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  return wasm.wasm_open_recovery(
    recoverySecret,
    blob,
    options?.expectedRecoveryId,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function encodeAccountSecretKey(ask: Uint8Array): string {
  return wasm.wasm_encode_account_secret_key(ask);
}

export function decodeAccountSecretKey(code: string): Uint8Array {
  return wasm.wasm_decode_account_secret_key(code);
}

export function encodeRecoverySecret(recoverySecret: Uint8Array): string {
  return wasm.wasm_encode_recovery_secret(recoverySecret);
}

export function decodeRecoverySecret(code: string): Uint8Array {
  return wasm.wasm_decode_recovery_secret(code);
}

export function deriveVaultKeys(
  vaultId: Uint8Array,
  keyVersion: number,
  vaultRootKey: Uint8Array,
  options?: { sigSuiteId?: number; kemFamily?: KemFamilyValue },
): DerivedVaultKeys {
  const parsed = JSON.parse(
    wasm.wasm_derive_vault_keys_json(
      vaultId,
      keyVersion,
      vaultRootKey,
      options?.sigSuiteId ?? Suites.MQG1_ED25519_MLDSA65,
      options?.kemFamily ?? KemFamily.XWing,
    ),
  ) as Record<string, string>;
  return {
    vaultItemKey: hexToBytes(parsed.vault_item_key_hex ?? ""),
    vaultItemKeyId: hexToBytes(parsed.vault_item_key_id_hex ?? ""),
    vaultStreamKey: hexToBytes(parsed.vault_stream_key_hex ?? ""),
    identityMqs1: hexToBytes(parsed.identity_mqs1_hex ?? ""),
    identityMqv1: hexToBytes(parsed.identity_mqv1_hex ?? ""),
    userKemMqd1: hexToBytes(parsed.user_kem_mqd1_hex ?? ""),
    userKemMqk1: hexToBytes(parsed.user_kem_mqk1_hex ?? ""),
  };
}

export function sealStreamSym(
  symKey: Uint8Array,
  keyId: Uint8Array,
  plaintext: Uint8Array,
  options?: { aad?: Uint8Array; suiteId?: number; chunkSize?: number },
): Uint8Array {
  return wasm.wasm_seal_stream_sym(
    symKey,
    keyId,
    plaintext,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQC1_SYM_AES256GCM,
    options?.chunkSize ?? 65_536,
  );
}

export function openStreamSymTwoPass(
  symKey: Uint8Array,
  streamBlob: Uint8Array,
  options?: {
    expectedKeyId?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  return wasm.wasm_open_stream_sym_two_pass(
    symKey,
    streamBlob,
    options?.expectedKeyId,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function sealStreamKem(
  recipientMqk1: Uint8Array,
  plaintext: Uint8Array,
  options?: { aad?: Uint8Array; suiteId?: number; chunkSize?: number },
): Uint8Array {
  return wasm.wasm_seal_stream_kem(
    recipientMqk1,
    plaintext,
    options?.aad ?? new Uint8Array(),
    options?.suiteId ?? Suites.MQC1_XWING_AES256GCM,
    options?.chunkSize ?? 65_536,
  );
}

export function openStreamKemTwoPass(
  secretMqd1: Uint8Array,
  streamBlob: Uint8Array,
  options?: { aad?: Uint8Array; policy?: PolicyProfile },
): Uint8Array {
  return wasm.wasm_open_stream_kem_two_pass(
    secretMqd1,
    streamBlob,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function sealVaultPayload(
  itemKey: Uint8Array,
  streamKey: Uint8Array,
  keyId: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  return wasm.wasm_seal_vault_payload(
    itemKey,
    streamKey,
    keyId,
    plaintext,
    aad ?? new Uint8Array(),
  );
}

export function openVaultPayload(
  itemKey: Uint8Array,
  streamKey: Uint8Array,
  blob: Uint8Array,
  options?: {
    expectedKeyId?: Uint8Array;
    aad?: Uint8Array;
    policy?: PolicyProfile;
  },
): Uint8Array {
  return wasm.wasm_open_vault_payload(
    itemKey,
    streamKey,
    blob,
    options?.expectedKeyId,
    options?.aad ?? new Uint8Array(),
    options?.policy ?? "standard",
  );
}

export function shamirSplit(
  secret: Uint8Array,
  threshold = 2,
  totalShares = 3,
): ShamirShareEntry[] {
  const raw = JSON.parse(
    wasm.wasm_shamir_split_json(secret, threshold, totalShares),
  ) as Array<{
    index: number;
    mqh1_hex: string;
    commitment_hex: string;
    printable_code: string;
  }>;
  return raw.map((e) => ({
    index: e.index,
    mqh1Blob: hexToBytes(e.mqh1_hex),
    commitment: hexToBytes(e.commitment_hex),
    printableCode: e.printable_code,
  }));
}

export function shamirCombine(shareBlobs: Uint8Array[]): Uint8Array {
  return wasm.wasm_shamir_combine_hex_json(
    JSON.stringify(shareBlobs.map(bytesToHex)),
  );
}

export function shamirCombineCodes(codes: string[]): Uint8Array {
  return wasm.wasm_shamir_combine_codes_json(JSON.stringify(codes));
}

export function shamirShareCommitment(mqh1Blob: Uint8Array): Uint8Array {
  return wasm.wasm_shamir_share_commitment(mqh1Blob);
}

export function shamirEncodeShareCode(mqh1Blob: Uint8Array): string {
  return wasm.wasm_shamir_encode_share_code(mqh1Blob);
}

export function shamirDecodeShareCode(code: string): Uint8Array {
  return wasm.wasm_shamir_decode_share_code(code);
}
