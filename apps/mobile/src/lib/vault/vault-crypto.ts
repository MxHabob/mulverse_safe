/**
 * Canonical binary AAD, Vault Root Bundle derivation, signed Vault State Heads,
 * and `MQG1` signing/verification helpers for Mulverse Safe Mobile.
 *
 * Wire formats intentionally mirror `apps/api-rust/crates/safe-crypto/src/{aad,vault_head,legacy}.rs`
 * byte-for-byte. Hybrid `MQG1` operations are delegated to the linked
 * `@mulverse/ms-pqv-mobile` UniFFI module; if the native module is unavailable
 * the helpers fail closed instead of silently falling back to weaker crypto.
 */

import * as Crypto from "expo-crypto";
import {
  getOptionalNativeMsPqvModule,
  type FfiPolicyProfile,
  type NativeMsPqvModule,
} from "@mulverse/ms-pqv-mobile";

export const SUITE_MQN1_XWING_AES256GCM = 0x0101;
export const SUITE_MQG1_ED25519_MLDSA65 = 0x0301;
export const SUITE_MQP1_PORTABLE_AES256GCM = 0x0401;
export const MQP1_ARGON2_MEMORY_KIB = 32768;
export const MQP1_ARGON2_TIME_COST = 3;
export const MQP1_ARGON2_PARALLELISM = 1;
export const KEM_FAMILY_XWING = 0x01;
export const DOMAIN_VAULT_STATE_HEAD = "vault.state.head";
export const DOMAIN_LEGACY_MANIFEST = "legacy.policy.manifest";
export const DOMAIN_MOBILE_RULES = "mobile.rules.bundle";

const AAD_VERSION = 0x01;
const VAULT_BUNDLE_VERSION = 0x01;
const VAULT_BUNDLE_LEN = 53;

const ENC = new TextEncoder();

export interface VaultRootBundle {
  vaultId: Uint8Array;
  keyVersion: number;
  rootKey: Uint8Array;
}

export interface DerivedVaultKeys {
  vaultItemKey: Uint8Array;
  vaultItemKeyId: Uint8Array;
  vaultStreamKey: Uint8Array;
  identitySigningBlob: Uint8Array;
  identityVerificationBlob: Uint8Array;
  userKemSecretBlob: Uint8Array;
  userKemPublicBlob: Uint8Array;
}

export interface VaultStateHeadWire {
  org_id: string;
  user_id: string;
  vault_id: string;
  device_id?: string;
  parent_head_hash_hex?: string;
  vault_epoch: number;
  key_version: number;
  item_count: number;
  merkle_root_hex: string;
  updated_at_unix: number;
}

export interface LegacyPolicyManifestWire {
  plan_id: string;
  org_id: string;
  owner_user_id: string;
  threshold: number;
  total_shares: number;
  policy_version: number;
  silence_days: number;
  grace_hours: number;
  revoked: boolean;
  share_commitments: number[][];
  heir_rids: number[][];
}

// ---------------------------------------------------------------------------
// Byte / encoding helpers
// ---------------------------------------------------------------------------

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function assertSafeU64(value: number, field: string): number {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > Number.MAX_SAFE_INTEGER
  ) {
    throw new Error(`${field} must be a safe non-negative integer`);
  }
  return value;
}

export function u8(value: number, field: string): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xff) {
    throw new Error(`${field} out of u8 range`);
  }
  return new Uint8Array([value]);
}

export function u16Be(value: number, field: string): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new Error(`${field} out of u16 range`);
  }
  return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
}

export function u32Be(value: number, field: string): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error(`${field} out of u32 range`);
  }
  return new Uint8Array([
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
}

export function u64Be(value: number, field: string): Uint8Array {
  let v = BigInt(assertSafeU64(value, field));
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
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

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

export function base64ToBytes(input: string): Uint8Array {
  const binary = atob(input.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function uuidToBytes(uuid: string): Uint8Array {
  const clean = uuid.trim().toLowerCase();
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
      clean,
    )
  ) {
    throw new Error("Invalid UUID");
  }
  return hexToBytes(clean.replace(/-/g, ""));
}

export function bytesToUuid(bytes: Uint8Array): string {
  if (bytes.length !== 16) throw new Error("UUID must be 16 bytes");
  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function pushLenPrefixed(out: number[], bytes: Uint8Array): void {
  const len = u32Be(bytes.length, "aad field length");
  out.push(...len, ...bytes);
}

// ---------------------------------------------------------------------------
// Canonical binary AAD builders (match safe-crypto/src/aad.rs)
// ---------------------------------------------------------------------------

export function buildVaultItemAad(params: {
  orgId: string;
  userId: string;
  itemId: string;
  itemKind: string;
  keyVersion: number;
  itemVersion: number;
}): Uint8Array {
  const out: number[] = [];
  out.push(...ENC.encode("mulverse-safe|aad|vault-item|"), AAD_VERSION);
  out.push(...uuidToBytes(params.orgId));
  out.push(...uuidToBytes(params.userId));
  pushLenPrefixed(out, ENC.encode(params.itemId));
  pushLenPrefixed(out, ENC.encode(params.itemKind));
  out.push(...u32Be(params.keyVersion, "keyVersion"));
  out.push(...u64Be(params.itemVersion, "itemVersion"));
  return new Uint8Array(out);
}

export function buildLegacySnapshotAad(params: {
  orgId: string;
  ownerUserId: string;
  planId: string;
  policyVersion: number;
}): Uint8Array {
  const out: number[] = [];
  out.push(...ENC.encode("mulverse-safe|aad|legacy-snapshot|"), AAD_VERSION);
  out.push(...uuidToBytes(params.orgId));
  out.push(...uuidToBytes(params.ownerUserId));
  out.push(...uuidToBytes(params.planId));
  out.push(...u32Be(params.policyVersion, "policyVersion"));
  return new Uint8Array(out);
}

export function buildLegacyShareKemAad(params: {
  orgId: string;
  ownerUserId: string;
  planId: string;
  policyVersion: number;
  shareIndex: number;
}): Uint8Array {
  const out: number[] = [];
  out.push(...ENC.encode("mulverse-safe|aad|legacy-share-kem|"), AAD_VERSION);
  out.push(...uuidToBytes(params.orgId));
  out.push(...uuidToBytes(params.ownerUserId));
  out.push(...uuidToBytes(params.planId));
  out.push(...u32Be(params.policyVersion, "policyVersion"));
  out.push(...u8(params.shareIndex, "shareIndex"));
  return new Uint8Array(out);
}

export function buildVaultRootAad(params: {
  orgId: string;
  userId: string;
  vaultId: string;
  keyVersion: number;
}): Uint8Array {
  const out: number[] = [];
  out.push(...ENC.encode("mulverse-safe|aad|vault-root|"), AAD_VERSION);
  out.push(...uuidToBytes(params.orgId));
  out.push(...uuidToBytes(params.userId));
  out.push(...uuidToBytes(params.vaultId));
  out.push(...u32Be(params.keyVersion, "keyVersion"));
  return new Uint8Array(out);
}

// ---------------------------------------------------------------------------
// VaultRootBundle encode/decode
// ---------------------------------------------------------------------------

export function encodeVaultRootBundle(bundle: VaultRootBundle): Uint8Array {
  if (bundle.vaultId.length !== 16) throw new Error("vaultId must be 16 bytes");
  if (bundle.rootKey.length !== 32) throw new Error("rootKey must be 32 bytes");
  if (!Number.isInteger(bundle.keyVersion) || bundle.keyVersion < 1) {
    throw new Error("keyVersion must be >= 1");
  }
  return concatBytes(
    new Uint8Array([VAULT_BUNDLE_VERSION]),
    bundle.vaultId,
    u32Be(bundle.keyVersion, "keyVersion"),
    bundle.rootKey,
  );
}

export function decodeVaultRootBundle(raw: Uint8Array): VaultRootBundle {
  if (raw.length !== VAULT_BUNDLE_LEN || raw[0] !== VAULT_BUNDLE_VERSION) {
    throw new Error("Invalid VaultRootBundle encoding");
  }
  const keyVersion =
    (((raw[17] ?? 0) << 24) |
      ((raw[18] ?? 0) << 16) |
      ((raw[19] ?? 0) << 8) |
      (raw[20] ?? 0)) >>>
    0;
  if (keyVersion < 1)
    throw new Error("VaultRootBundle keyVersion must be >= 1");
  return {
    vaultId: raw.slice(1, 17),
    keyVersion,
    rootKey: raw.slice(21, 53),
  };
}

export async function createVaultRootBundle(): Promise<VaultRootBundle> {
  return {
    vaultId: await Crypto.getRandomBytesAsync(16),
    keyVersion: 1,
    rootKey: await Crypto.getRandomBytesAsync(32),
  };
}

// ---------------------------------------------------------------------------
// Native bridge helpers (fail closed)
// ---------------------------------------------------------------------------

function requireNativeMsPqv(operation: string): NativeMsPqvModule {
  const native = getOptionalNativeMsPqvModule();
  if (!native) {
    throw new Error(
      `MS-PQV native module is required for ${operation}; build a dev-client/production binary with @mulverse/ms-pqv-mobile linked.`,
    );
  }
  return native;
}

export async function deriveVaultKeysNative(
  bundle: VaultRootBundle,
): Promise<DerivedVaultKeys> {
  const native = requireNativeMsPqv("vault key derivation");
  const result = await native.deriveVaultKeys(
    bytesToBase64(bundle.vaultId),
    bundle.keyVersion,
    bytesToBase64(bundle.rootKey),
    SUITE_MQG1_ED25519_MLDSA65,
    KEM_FAMILY_XWING,
  );
  const derived: DerivedVaultKeys = {
    vaultItemKey: base64ToBytes(result.vaultItemKeyB64),
    vaultItemKeyId: base64ToBytes(result.vaultItemKeyIdB64),
    vaultStreamKey: base64ToBytes(result.vaultStreamKeyB64),
    identitySigningBlob: base64ToBytes(result.identitySigningBlobB64),
    identityVerificationBlob: base64ToBytes(result.identityVerificationBlobB64),
    userKemSecretBlob: base64ToBytes(result.userKemSecretBlobB64),
    userKemPublicBlob: base64ToBytes(result.userKemPublicBlobB64),
  };
  if (
    derived.vaultItemKey.length !== 32 ||
    derived.vaultItemKeyId.length !== 8 ||
    derived.vaultStreamKey.length !== 32
  ) {
    throw new Error("Derived vault key material has invalid length");
  }
  return derived;
}

export function vaultCiphertextPrefix(envelope: Uint8Array): "MQN1" | "MQC1" {
  if (
    envelope.length >= 4 &&
    envelope[0] === 0x4d &&
    envelope[1] === 0x51 &&
    envelope[2] === 0x4e &&
    envelope[3] === 0x31
  ) {
    return "MQN1";
  }
  if (
    envelope.length >= 4 &&
    envelope[0] === 0x4d &&
    envelope[1] === 0x51 &&
    envelope[2] === 0x43 &&
    envelope[3] === 0x31
  ) {
    return "MQC1";
  }
  throw new Error("Unexpected MS-PQV vault envelope magic");
}

export async function sealVaultItemNative(params: {
  derived: DerivedVaultKeys;
  plaintext: Uint8Array;
  aad: Uint8Array;
}): Promise<{ ciphertext: string; envelope: Uint8Array }> {
  const native = requireNativeMsPqv("vault payload encryption");
  const envB64 = await native.sealVaultPayload(
    bytesToBase64(params.derived.vaultItemKey),
    bytesToBase64(params.derived.vaultStreamKey),
    bytesToBase64(params.derived.vaultItemKeyId),
    bytesToBase64(params.plaintext),
    bytesToBase64(params.aad),
  );
  const envelope = base64ToBytes(envB64);
  const prefix = vaultCiphertextPrefix(envelope);
  return { ciphertext: `${prefix}:${envB64}`, envelope };
}

export async function openVaultItemNative(params: {
  derived: DerivedVaultKeys;
  ciphertext: string;
  aad: Uint8Array;
  policy?: FfiPolicyProfile;
}): Promise<Uint8Array> {
  const native = requireNativeMsPqv("vault payload decryption");
  const colon = params.ciphertext.indexOf(":");
  const raw =
    colon > 0 ? params.ciphertext.slice(colon + 1) : params.ciphertext;
  const plainB64 = await native.openVaultPayload(
    bytesToBase64(params.derived.vaultItemKey),
    bytesToBase64(params.derived.vaultStreamKey),
    raw,
    bytesToBase64(params.derived.vaultItemKeyId),
    bytesToBase64(params.aad),
    params.policy ?? "mulverse_vault",
  );
  return base64ToBytes(plainB64);
}

export async function signMqg1Hex(params: {
  signingBlob: Uint8Array;
  payload: Uint8Array;
  domain: string;
  counter?: number | null;
  notBefore?: number | null;
  expiresAt?: number | null;
  nonce?: Uint8Array | null;
}): Promise<string> {
  const native = requireNativeMsPqv("MQG1 signing");
  const sigB64 = await native.sigSign(
    bytesToBase64(params.signingBlob),
    bytesToBase64(params.payload),
    params.domain,
    params.notBefore ?? null,
    params.expiresAt ?? null,
    params.nonce ? bytesToBase64(params.nonce) : null,
    params.counter ?? null,
  );
  return bytesToHex(base64ToBytes(sigB64));
}

export interface VerifiedMqg1Metadata {
  suiteId: number;
  keyIdB64: string;
  domainPurpose: string;
  counter: number | null;
}

export async function verifyMqg1Hex(params: {
  verificationBlob: Uint8Array;
  signatureHex: string;
  payload: Uint8Array;
  domain: string;
  nowUnix?: number | null;
  maxClockSkewSecs?: number;
  requireTimeBounds?: boolean;
  expectedNonce?: Uint8Array | null;
  minCounter?: number | null;
  policy?: FfiPolicyProfile;
}): Promise<VerifiedMqg1Metadata> {
  const native = requireNativeMsPqv("MQG1 verification");
  const sigBytes = hexToBytes(params.signatureHex);
  return native.sigVerify(
    bytesToBase64(params.verificationBlob),
    bytesToBase64(sigBytes),
    bytesToBase64(params.payload),
    {
      expectedDomain: params.domain,
      nowUnix: params.nowUnix ?? null,
      maxClockSkewSecs: params.maxClockSkewSecs ?? 0,
      requireTimeBounds: params.requireTimeBounds ?? false,
      expectedNonceB64: params.expectedNonce
        ? bytesToBase64(params.expectedNonce)
        : null,
      minCounter: params.minCounter ?? null,
    },
    params.policy ?? "standard",
  );
}

// ---------------------------------------------------------------------------
// Merkle root + VaultStateHead canonical encoding (match safe-crypto/vault_head.rs)
// ---------------------------------------------------------------------------

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  try {
    const subtle = globalThis.crypto?.subtle;
    if (subtle) {
      const digest = await subtle.digest("SHA-256", data as BufferSource);
      return new Uint8Array(digest);
    }
  } catch {
    // Fall through to Expo native digest below.
  }
  const digest = await Crypto.digest(
    Crypto.CryptoDigestAlgorithm.SHA256,
    data as BufferSource,
  );
  return new Uint8Array(digest);
}

export interface VaultLeafInput {
  id: string;
  version: number;
  deleted: boolean;
  ciphertext: string;
}

function compareUtf8(a: string, b: string): number {
  const ab = ENC.encode(a);
  const bb = ENC.encode(b);
  const len = Math.min(ab.length, bb.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (ab[i] ?? 0) - (bb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return ab.length - bb.length;
}

export async function computeVaultMerkleRoot(
  items: VaultLeafInput[],
): Promise<Uint8Array> {
  if (items.length === 0) {
    return sha256Bytes(ENC.encode("mulverse-safe|vault-merkle|empty|v1"));
  }
  const sorted = [...items].sort((a, b) => compareUtf8(a.id, b.id));
  let level = await Promise.all(
    sorted.map(async (item) => {
      const idBytes = ENC.encode(item.id);
      const ciphertextSha = await sha256Bytes(ENC.encode(item.ciphertext));
      return sha256Bytes(
        concatBytes(
          new Uint8Array([0x00]),
          ENC.encode("MS-VAULT-LEAF-v1|"),
          u32Be(idBytes.length, "item id length"),
          idBytes,
          u64Be(item.version, "item version"),
          u8(item.deleted ? 1 : 0, "deleted"),
          ciphertextSha,
        ),
      );
    }),
  );
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] ?? new Uint8Array(32);
      const right = level[i + 1] ?? left;
      next.push(
        await sha256Bytes(
          concatBytes(
            new Uint8Array([0x01]),
            ENC.encode("MS-VAULT-NODE-v1|"),
            left,
            right,
          ),
        ),
      );
    }
    level = next;
  }
  return (
    level[0] ??
    (await sha256Bytes(ENC.encode("mulverse-safe|vault-merkle|empty|v1")))
  );
}

const NIL_UUID = "00000000-0000-0000-0000-000000000000";
const ZERO_HASH_HEX = "0".repeat(64);

export async function buildVaultStateHeadBytes(
  head: VaultStateHeadWire,
): Promise<Uint8Array> {
  const merkleRoot = hexToBytes(head.merkle_root_hex);
  if (merkleRoot.length !== 32) {
    throw new Error("merkle_root_hex must be 32 bytes");
  }
  const parentHex = head.parent_head_hash_hex?.trim() || ZERO_HASH_HEX;
  const parentHash = hexToBytes(parentHex);
  if (parentHash.length !== 32) {
    throw new Error("parent_head_hash_hex must be 32 bytes");
  }
  const deviceId = head.device_id?.trim() || NIL_UUID;
  return concatBytes(
    ENC.encode("MSVH"),
    new Uint8Array([0x02]),
    uuidToBytes(head.org_id),
    uuidToBytes(head.user_id),
    uuidToBytes(head.vault_id),
    uuidToBytes(deviceId),
    parentHash,
    u64Be(head.vault_epoch, "vault_epoch"),
    u32Be(head.key_version, "key_version"),
    u64Be(head.item_count, "item_count"),
    merkleRoot,
    u64Be(head.updated_at_unix, "updated_at_unix"),
  );
}

export async function computeVaultStateHeadHashHex(
  head: VaultStateHeadWire,
): Promise<string> {
  return bytesToHex(await sha256Bytes(await buildVaultStateHeadBytes(head)));
}

// ---------------------------------------------------------------------------
// Legacy Policy Manifest canonical encoding (match safe-crypto/legacy.rs)
// ---------------------------------------------------------------------------

export function buildLegacyManifestCanonicalBytes(
  manifest: LegacyPolicyManifestWire,
): Uint8Array {
  if (manifest.threshold !== 2 || manifest.total_shares !== 3) {
    throw new Error("Digital Legacy enforces 2-of-3 Shamir threshold");
  }
  if (
    manifest.share_commitments.length !== 3 ||
    manifest.share_commitments.some((c) => c.length !== 32)
  ) {
    throw new Error(
      "Manifest must contain exactly 3 x 32-byte share commitments",
    );
  }
  if (manifest.heir_rids.length > 8) {
    throw new Error("Manifest has too many heir_rids");
  }
  const out: number[] = [];
  out.push(...ENC.encode("MSLM"), 0x01);
  out.push(...uuidToBytes(manifest.plan_id));
  out.push(...uuidToBytes(manifest.org_id));
  out.push(...uuidToBytes(manifest.owner_user_id));
  out.push(...u8(manifest.threshold, "threshold"));
  out.push(...u8(manifest.total_shares, "total_shares"));
  out.push(...u32Be(manifest.policy_version, "policy_version"));
  out.push(...u16Be(manifest.silence_days, "silence_days"));
  out.push(...u16Be(manifest.grace_hours, "grace_hours"));
  out.push(...u8(manifest.revoked ? 1 : 0, "revoked"));
  for (const commitment of manifest.share_commitments) {
    out.push(...commitment);
  }
  out.push(...u8(manifest.heir_rids.length, "heir_rids length"));
  for (const rid of manifest.heir_rids) {
    if (rid.length !== 8) throw new Error("heir_rid must be 8 bytes");
    out.push(...rid);
  }
  return new Uint8Array(out);
}

export function validateLegacyManifestWire(
  manifest: LegacyPolicyManifestWire,
): LegacyPolicyManifestWire {
  if (
    typeof manifest !== "object" ||
    manifest === null ||
    typeof manifest.plan_id !== "string" ||
    typeof manifest.org_id !== "string" ||
    typeof manifest.owner_user_id !== "string"
  ) {
    throw new Error("Malformed legacy manifest identifiers");
  }
  // Validate canonical UUID fields and ranges.
  uuidToBytes(manifest.plan_id);
  uuidToBytes(manifest.org_id);
  uuidToBytes(manifest.owner_user_id);
  if (manifest.threshold !== 2 || manifest.total_shares !== 3) {
    throw new Error("Legacy manifest must enforce 2-of-3 threshold");
  }
  assertSafeU64(manifest.policy_version, "policy_version");
  if (manifest.policy_version < 1 || manifest.policy_version > 0xffffffff) {
    throw new Error("Legacy manifest policy_version out of range");
  }
  if (
    !Number.isInteger(manifest.silence_days) ||
    manifest.silence_days < 0 ||
    manifest.silence_days > 0xffff
  ) {
    throw new Error("Legacy manifest silence_days out of range");
  }
  if (
    !Number.isInteger(manifest.grace_hours) ||
    manifest.grace_hours < 0 ||
    manifest.grace_hours > 0xffff
  ) {
    throw new Error("Legacy manifest grace_hours out of range");
  }
  if (typeof manifest.revoked !== "boolean") {
    throw new Error("Legacy manifest revoked flag must be boolean");
  }
  if (
    !Array.isArray(manifest.share_commitments) ||
    manifest.share_commitments.length !== 3 ||
    manifest.share_commitments.some(
      (c) =>
        !Array.isArray(c) ||
        c.length !== 32 ||
        c.some((b) => !Number.isInteger(b) || b < 0 || b > 0xff),
    )
  ) {
    throw new Error("Legacy manifest share_commitments must be 3 x 32 bytes");
  }
  if (!Array.isArray(manifest.heir_rids) || manifest.heir_rids.length > 8) {
    throw new Error("Legacy manifest heir_rids invalid");
  }
  for (const rid of manifest.heir_rids) {
    if (
      !Array.isArray(rid) ||
      rid.length !== 8 ||
      rid.some((b) => !Number.isInteger(b) || b < 0 || b > 0xff)
    ) {
      throw new Error("Legacy manifest heir_rid must be 8 bytes");
    }
  }
  // Ensure canonical encode succeeds with validated bounds.
  buildLegacyManifestCanonicalBytes(manifest);
  return manifest;
}

export function parseLegacyManifestJson(
  manifestJson: string,
): LegacyPolicyManifestWire {
  let parsed: unknown;
  try {
    parsed = JSON.parse(manifestJson);
  } catch {
    throw new Error("manifest_json is not valid JSON");
  }
  return validateLegacyManifestWire(parsed as LegacyPolicyManifestWire);
}

export async function verifyLegacyManifest(params: {
  manifestJson: string;
  signatureHex: string;
  ownerIdentityMqv1Hex: string;
  expectedPlanId?: string;
  expectedOrgId?: string;
  expectedOwnerUserId?: string;
}): Promise<LegacyPolicyManifestWire> {
  const manifest = parseLegacyManifestJson(params.manifestJson);
  if (manifest.revoked) {
    throw new Error("Legacy manifest is revoked");
  }
  if (
    params.expectedPlanId &&
    manifest.plan_id.toLowerCase() !== params.expectedPlanId.toLowerCase()
  ) {
    throw new Error("Legacy manifest plan_id mismatch");
  }
  if (
    params.expectedOrgId &&
    manifest.org_id.toLowerCase() !== params.expectedOrgId.toLowerCase()
  ) {
    throw new Error("Legacy manifest org_id mismatch");
  }
  if (
    params.expectedOwnerUserId &&
    manifest.owner_user_id.toLowerCase() !==
      params.expectedOwnerUserId.toLowerCase()
  ) {
    throw new Error("Legacy manifest owner_user_id mismatch");
  }
  const verificationBlob = hexToBytes(params.ownerIdentityMqv1Hex);
  if (verificationBlob.length === 0) {
    throw new Error("Owner identity verification key is empty");
  }
  const payload = buildLegacyManifestCanonicalBytes(manifest);
  const metadata = await verifyMqg1Hex({
    verificationBlob,
    signatureHex: params.signatureHex,
    payload,
    domain: DOMAIN_LEGACY_MANIFEST,
    minCounter: 1,
    requireTimeBounds: false,
    policy: "standard",
  });
  if (metadata.domainPurpose !== DOMAIN_LEGACY_MANIFEST) {
    throw new Error("Legacy manifest signature domain mismatch");
  }
  if (metadata.counter !== manifest.policy_version) {
    throw new Error("Legacy manifest signature counter mismatch");
  }
  return manifest;
}

// ---------------------------------------------------------------------------
// MQP1 Portable Recovery Kit (Master Password + optional ASK)
// ---------------------------------------------------------------------------

export interface ExportedVaultRecoveryKit {
  recoveryEnvelopeB64: string;
  vaultId: string;
  keyVersion: number;
  identityMqv1Hex: string;
}

export async function exportVaultRootKitNative(params: {
  bundle: VaultRootBundle;
  masterPassword: string;
  accountSecretKey?: Uint8Array | null;
  orgId: string;
  userId: string;
}): Promise<ExportedVaultRecoveryKit> {
  if (params.masterPassword.length < 12) {
    throw new Error(
      "Master password must be at least 12 characters to export a recovery kit",
    );
  }
  const native = requireNativeMsPqv("MQP1 recovery kit export");
  const vaultId = bytesToUuid(params.bundle.vaultId);
  const derived = await deriveVaultKeysNative(params.bundle);
  const aad = buildVaultRootAad({
    orgId: params.orgId,
    userId: params.userId,
    vaultId,
    keyVersion: params.bundle.keyVersion,
  });
  const encodedBundle = encodeVaultRootBundle(params.bundle);
  const askB64 = params.accountSecretKey
    ? bytesToBase64(params.accountSecretKey)
    : null;

  const recoveryEnvelopeB64 = await native.sealPortable(
    params.masterPassword,
    bytesToBase64(encodedBundle),
    askB64,
    bytesToBase64(aad),
    {
      suiteId: SUITE_MQP1_PORTABLE_AES256GCM,
      memoryKib: MQP1_ARGON2_MEMORY_KIB,
      timeCost: MQP1_ARGON2_TIME_COST,
      parallelism: MQP1_ARGON2_PARALLELISM,
      bucketPadding: true,
    },
  );
  return {
    recoveryEnvelopeB64,
    vaultId,
    keyVersion: params.bundle.keyVersion,
    identityMqv1Hex: bytesToHex(derived.identityVerificationBlob),
  };
}

export async function importVaultRootKitNative(params: {
  recoveryEnvelopeB64: string;
  masterPassword: string;
  accountSecretKey?: Uint8Array | null;
  orgId: string;
  userId: string;
  vaultId: string;
  keyVersion: number;
}): Promise<VaultRootBundle> {
  const native = requireNativeMsPqv("MQP1 recovery kit import");
  const aad = buildVaultRootAad({
    orgId: params.orgId,
    userId: params.userId,
    vaultId: params.vaultId,
    keyVersion: params.keyVersion,
  });
  const askB64 = params.accountSecretKey
    ? bytesToBase64(params.accountSecretKey)
    : null;
  const plainB64 = await native.openPortable(
    params.masterPassword,
    params.recoveryEnvelopeB64.trim(),
    askB64,
    bytesToBase64(aad),
    "mulverse_vault",
  );
  const bundle = decodeVaultRootBundle(base64ToBytes(plainB64));
  if (
    bytesToUuid(bundle.vaultId).toLowerCase() !== params.vaultId.toLowerCase()
  ) {
    throw new Error("Recovery kit vault_id does not match expected vault");
  }
  if (bundle.keyVersion !== params.keyVersion) {
    throw new Error("Recovery kit key_version does not match expected version");
  }
  return bundle;
}

export async function computeMqk1RecipientId(
  mqk1Bytes: Uint8Array,
): Promise<Uint8Array> {
  if (
    mqk1Bytes.length < 4 ||
    mqk1Bytes[0] !== 0x4d ||
    mqk1Bytes[1] !== 0x51 ||
    mqk1Bytes[2] !== 0x4b ||
    mqk1Bytes[3] !== 0x31
  ) {
    throw new Error("Invalid MQK1 public key blob");
  }
  const digest = await sha256Bytes(
    concatBytes(ENC.encode("MS-PQV-v1|rid|"), mqk1Bytes),
  );
  return digest.slice(0, 8);
}

export async function sealLegacyShareForHeirKem(params: {
  heirMqk1Hex: string;
  shareMqh1Bytes: Uint8Array;
  aad: Uint8Array;
}): Promise<{ envelopeHex: string; recipientId: Uint8Array }> {
  const native = requireNativeMsPqv("legacy heir KEM share sealing");
  const mqk1Bytes = hexToBytes(params.heirMqk1Hex);
  const recipientId = await computeMqk1RecipientId(mqk1Bytes);
  const envelopeB64 = await native.sealKem(
    bytesToBase64(mqk1Bytes),
    bytesToBase64(params.shareMqh1Bytes),
    bytesToBase64(params.aad),
    SUITE_MQN1_XWING_AES256GCM,
    true,
  );
  return {
    envelopeHex: bytesToHex(base64ToBytes(envelopeB64)),
    recipientId,
  };
}

export async function openLegacyShareFromHeirKem(params: {
  secretMqd1Blob: Uint8Array;
  envelopeHex: string;
  aad: Uint8Array;
}): Promise<Uint8Array> {
  const native = requireNativeMsPqv("legacy heir KEM share opening");
  const ptB64 = await native.openKem(
    bytesToBase64(params.secretMqd1Blob),
    bytesToBase64(hexToBytes(params.envelopeHex)),
    bytesToBase64(params.aad),
    "mulverse_vault",
  );
  return base64ToBytes(ptB64);
}
