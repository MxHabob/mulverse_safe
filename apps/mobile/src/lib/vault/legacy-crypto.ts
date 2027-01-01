/**
 * MS-PQV v1 Vault & Digital Legacy Cryptography Module for Mulverse Safe Mobile.
 *
 * - All NEW writes use **MS-PQV v1**:
 *   - `MQH1`: Branchless, lookup-table-free constant-time Shamir GF(256) (2-of-3)
 *     with `MSPQV-SH1-...` checksummed printable codes and per-share SHA-256 commitments.
 *   - `MQN1-Sym` (`0x0201`): AES-256-GCM + HKDF-SHA-512 (full header + AAD binding) +
 *     HMAC-SHA-256 Key Commitment + Canonical Bucket Padding (`256 B..=64 KiB`).
 *   - Delegates automatically to native UniFFI `MsPqvNative` (`@mulverse/ms-pqv-mobile`)
 *     when linked in a native dev-client / production build, and uses WebCrypto
 *     (`crypto.subtle`) + branchless TypeScript `MQH1` matching `ms_pqv_v1_vectors.json`
 *     byte-for-byte in Expo Go / Web / Jest.
 * - Read-only migration path (`MVL1-...` & legacy v0 `<b64>.<mac>`):
 *   ONLY used to decrypt pre-migration legacy packages during recovery; NEVER written.
 */

import * as Crypto from "expo-crypto";
import {
  getOptionalNativeMsPqvModule,
  type NativeMsPqvModule,
  // eslint-disable-next-line import/no-unresolved
} from "@mulverse/ms-pqv-mobile";

function getNativeMsPqv(): NativeMsPqvModule | null {
  return getOptionalNativeMsPqvModule();
}

// ---------------------------------------------------------------------------
// MS-PQV v1 Normative Constants (matching MS_PQV_V1_SPEC.md)
// ---------------------------------------------------------------------------

const PROTOCOL_VERSION = 0x01;
const MAGIC_MQN1 = new Uint8Array([0x4d, 0x51, 0x4e, 0x31]); // "MQN1"
const MAGIC_MQH1 = new Uint8Array([0x4d, 0x51, 0x48, 0x31]); // "MQH1"
const SUITE_MQN1_SYM_AES256GCM = 0x0201;
const FLAG_BUCKET_PADDED = 0x0001;

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const DOM_MQN1_SYM_KDF = ENC.encode("MS-PQV-v1|mqn1-sym|kdf|");
const DOM_MQN1_COMMIT = ENC.encode("MS-PQV-v1|mqn1|commit|");
const DOM_SHAMIR_COMMIT = ENC.encode("MS-PQV-v1|shamir-share-commit|");
const DOM_SHARE_CHECKSUM = ENC.encode("MS-PQV-v1|share-checksum|");

const BUCKETS = [
  256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
] as const;
const MAX_BUCKET_PLAINTEXT = 65532;
const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// ---------------------------------------------------------------------------
// Byte & Constant-Time Helpers
// ---------------------------------------------------------------------------

function concatBytes(...parts: Uint8Array[]): Uint8Array {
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

function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function u16Be(v: number): Uint8Array {
  return new Uint8Array([(v >>> 8) & 0xff, v & 0xff]);
}

function u32Be(v: number): Uint8Array {
  return new Uint8Array([
    (v >>> 24) & 0xff,
    (v >>> 16) & 0xff,
    (v >>> 8) & 0xff,
    v & 0xff,
  ]);
}

function readU16Be(b: Uint8Array, off: number): number {
  return ((b[off] ?? 0) << 8) | (b[off + 1] ?? 0);
}

function readU32Be(b: Uint8Array, off: number): number {
  return (
    (((b[off] ?? 0) << 24) |
      ((b[off + 1] ?? 0) << 16) |
      ((b[off + 2] ?? 0) << 8) |
      (b[off + 3] ?? 0)) >>>
    0
  );
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function fromBase64(input: string): Uint8Array {
  const binary = atob(input.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array {
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (input.length % 4)) % 4);
  return fromBase64(padded);
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function b32EncodeNoPad(data: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bitsLeft = 0;
  for (let i = 0; i < data.length; i += 1) {
    buffer = (buffer << 8) | (data[i] ?? 0);
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      out += B32_ALPHABET[(buffer >>> bitsLeft) & 0x1f];
    }
  }
  if (bitsLeft > 0) {
    out += B32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }
  return out;
}

function b32DecodeNoPad(input: string): Uint8Array {
  if (
    input.length % 8 === 1 ||
    input.length % 8 === 3 ||
    input.length % 8 === 6
  ) {
    throw new Error("Invalid Base32 length");
  }
  const out: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    let val = -1;
    if (ch >= 65 && ch <= 90)
      val = ch - 65; // A-Z
    else if (ch >= 50 && ch <= 55)
      val = ch - 50 + 26; // 2-7
    else throw new Error("Invalid Base32 character");
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      out.push((buffer >>> bitsLeft) & 0xff);
    }
  }
  if (bitsLeft > 0 && (buffer & ((1 << bitsLeft) - 1)) !== 0) {
    throw new Error("Non-canonical trailing Base32 bits rejected");
  }
  return new Uint8Array(out);
}

// ---------------------------------------------------------------------------
// Branchless, Lookup-Table-Free GF(256) Arithmetic (MS-PQV v1 Section 10)
// ---------------------------------------------------------------------------

function gfMul(a: number, b: number): number {
  let x = a & 0xff;
  const y = b & 0xff;
  let acc = 0;
  for (let i = 0; i < 8; i += 1) {
    const bitMask = -((y >>> i) & 1) & 0xff;
    acc ^= x & bitMask;
    const hiMask = -((x >>> 7) & 1) & 0xff;
    x = ((x << 1) & 0xff) ^ (0x1b & hiMask);
  }
  return acc;
}

function gfInv(a: number): number {
  const x = a & 0xff;
  const a2 = gfMul(x, x);
  const a3 = gfMul(a2, x);
  const a6 = gfMul(a3, a3);
  const a12 = gfMul(a6, a6);
  const a15 = gfMul(a12, a3);
  const a30 = gfMul(a15, a15);
  const a60 = gfMul(a30, a30);
  const a120 = gfMul(a60, a60);
  const a240 = gfMul(a120, a120);
  const a252 = gfMul(a240, a12);
  return gfMul(a252, a2);
}

function evalPoly(coeffs: Uint8Array, x: number): number {
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = gfMul(acc, x) ^ (coeffs[i] ?? 0);
  }
  return acc;
}

// ---------------------------------------------------------------------------
// WebCrypto Primitives (SHA-256, HKDF-SHA-512, HMAC-SHA-256, AES-256-GCM)
// ---------------------------------------------------------------------------

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "WebCrypto subtle unavailable; link native @mulverse/ms-pqv-mobile UniFFI module",
    );
  }
  return subtle;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const buf = await getSubtle().digest("SHA-256", data as BufferSource);
  return new Uint8Array(buf);
}

async function hmacSha256(
  key: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const k = await getSubtle().importKey(
    "raw",
    key as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await getSubtle().sign("HMAC", k, data as BufferSource);
  return new Uint8Array(sig);
}

async function hkdfSha512(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const baseKey = await getSubtle().importKey(
    "raw",
    ikm as BufferSource,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await getSubtle().deriveBits(
    {
      name: "HKDF",
      hash: "SHA-512",
      salt: salt as BufferSource,
      info: info as BufferSource,
    },
    baseKey,
    length * 8,
  );
  return new Uint8Array(bits);
}

// ---------------------------------------------------------------------------
// Canonical Bucket Padding (MS-PQV v1 Section 5.4)
// ---------------------------------------------------------------------------

function bucketPad(plaintext: Uint8Array): Uint8Array {
  if (plaintext.length > MAX_BUCKET_PLAINTEXT) {
    throw new Error("Payload exceeds MAX_BUCKET_PLAINTEXT (65,532 B)");
  }
  const required = 4 + plaintext.length;
  const bucketSize = BUCKETS.find((b) => b >= required);
  if (!bucketSize) {
    throw new Error("Payload exceeds maximum bucket size");
  }
  const out = new Uint8Array(bucketSize);
  out.set(u32Be(plaintext.length), 0);
  out.set(plaintext, 4);
  return out;
}

function bucketUnpad(frame: Uint8Array): Uint8Array {
  if (!(BUCKETS as readonly number[]).includes(frame.length)) {
    throw new Error("decryption failed");
  }
  const plainLen = readU32Be(frame, 0);
  const required = 4 + plainLen;
  if (plainLen > MAX_BUCKET_PLAINTEXT || required > frame.length) {
    throw new Error("decryption failed");
  }
  const minimal = BUCKETS.find((b) => b >= required);
  if (minimal !== frame.length) {
    throw new Error("decryption failed");
  }
  let acc = 0;
  for (let i = required; i < frame.length; i += 1) {
    acc |= frame[i] ?? 0;
  }
  if (acc !== 0) {
    throw new Error("decryption failed");
  }
  return frame.slice(4, required);
}

// ---------------------------------------------------------------------------
// MQH1 Shamir Secret Sharing (MS-PQV v1 Section 10)
// ---------------------------------------------------------------------------

export interface LegacyShare {
  index: number;
  code: string;
  mqh1Blob: Uint8Array;
  commitmentHex: string;
}

function encodeMqh1Blob(
  threshold: number,
  totalShares: number,
  shareIndex: number,
  shareId: Uint8Array,
  shareBytes: Uint8Array,
): Uint8Array {
  return concatBytes(
    MAGIC_MQH1,
    new Uint8Array([PROTOCOL_VERSION, threshold, totalShares, shareIndex]),
    u16Be(shareBytes.length),
    shareId,
    shareBytes,
  );
}

export function decodeMqh1Blob(blob: Uint8Array): {
  threshold: number;
  totalShares: number;
  shareIndex: number;
  shareId: Uint8Array;
  shareBytes: Uint8Array;
} {
  if (blob.length < 26 || !ctEqual(blob.slice(0, 4), MAGIC_MQH1)) {
    throw new Error("Invalid MQH1 share magic or length");
  }
  const ver = blob[4] ?? 0;
  const threshold = blob[5] ?? 0;
  const totalShares = blob[6] ?? 0;
  const shareIndex = blob[7] ?? 0;
  const secretLen = readU16Be(blob, 8);
  if (
    ver !== PROTOCOL_VERSION ||
    threshold < 2 ||
    threshold > totalShares ||
    shareIndex < 1 ||
    shareIndex > totalShares ||
    secretLen < 16 ||
    secretLen > 1024 ||
    blob.length !== 26 + secretLen
  ) {
    throw new Error("Malformed MQH1 share");
  }
  return {
    threshold,
    totalShares,
    shareIndex,
    shareId: blob.slice(10, 26),
    shareBytes: blob.slice(26),
  };
}

export async function computeShareCommitmentHex(
  mqh1Blob: Uint8Array,
): Promise<string> {
  const native = getNativeMsPqv();
  if (native) {
    const commitB64 = await native.shamirShareCommitment(toBase64(mqh1Blob));
    return bytesToHex(fromBase64(commitB64));
  }
  decodeMqh1Blob(mqh1Blob);
  const digest = await sha256(concatBytes(DOM_SHAMIR_COMMIT, mqh1Blob));
  return bytesToHex(digest);
}

async function encodeShareCode(mqh1Blob: Uint8Array): Promise<string> {
  const checksum = (
    await sha256(concatBytes(DOM_SHARE_CHECKSUM, mqh1Blob))
  ).slice(0, 4);
  const b32 = b32EncodeNoPad(concatBytes(mqh1Blob, checksum));
  const groups: string[] = [];
  for (let i = 0; i < b32.length; i += 4) {
    groups.push(b32.slice(i, i + 4));
  }
  return `MSPQV-SH1-${groups.join("-")}`;
}

export async function decodeShareCode(code: string): Promise<Uint8Array> {
  const normalized = code.replace(/[\s-]+/g, "").toUpperCase();
  if (!normalized.startsWith("MSPQVSH1")) {
    throw new Error("Invalid MSPQV-SH1 share prefix");
  }
  const body = normalized.slice("MSPQVSH1".length);
  const raw = b32DecodeNoPad(body);
  if (raw.length < 26 + 16 + 4) {
    throw new Error("MSPQV-SH1 share too short");
  }
  const mqh1Blob = raw.slice(0, raw.length - 4);
  const checksum = raw.slice(raw.length - 4);
  const expected = (
    await sha256(concatBytes(DOM_SHARE_CHECKSUM, mqh1Blob))
  ).slice(0, 4);
  if (!ctEqual(checksum, expected)) {
    throw new Error("MSPQV-SH1 share checksum mismatch");
  }
  decodeMqh1Blob(mqh1Blob);
  return mqh1Blob;
}

/**
 * Splits a 16..=1024 byte secret into `totalShares` canonical **MS-PQV v1 `MQH1`**
 * shares using branchless, lookup-table-free `GF(256)` Shamir arithmetic.
 */
export async function splitSecret(
  secret: Uint8Array,
  totalShares = 3,
  threshold = 2,
): Promise<LegacyShare[]> {
  if (secret.length < 16 || secret.length > 1024) {
    throw new Error("Secret length must be in 16..=1024 bytes");
  }
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new Error("Invalid Shamir threshold or share count");
  }

  const native = getNativeMsPqv();
  if (native) {
    const items = await native.shamirSplit(
      toBase64(secret),
      threshold,
      totalShares,
    );
    return items.map((item) => ({
      index: item.index,
      code: item.printableCode,
      mqh1Blob: fromBase64(item.mqh1BlobB64),
      commitmentHex: bytesToHex(fromBase64(item.commitmentB64)),
    }));
  }

  const shareId = Crypto.getRandomBytes(16);
  const outputs: Uint8Array[] = Array.from(
    { length: totalShares },
    () => new Uint8Array(secret.length),
  );

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx += 1) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx] ?? 0;
    const rand = Crypto.getRandomBytes(threshold - 1);
    for (let c = 1; c < threshold; c += 1) {
      coeffs[c] = rand[c - 1] ?? 0;
    }
    for (let s = 0; s < totalShares; s += 1) {
      const target = outputs[s];
      if (target) target[byteIdx] = evalPoly(coeffs, s + 1);
    }
  }

  const result: LegacyShare[] = [];
  for (let s = 0; s < totalShares; s += 1) {
    const mqh1Blob = encodeMqh1Blob(
      threshold,
      totalShares,
      s + 1,
      shareId,
      outputs[s] ?? new Uint8Array(),
    );
    const code = await encodeShareCode(mqh1Blob);
    const commitmentHex = await computeShareCommitmentHex(mqh1Blob);
    result.push({ index: s + 1, code, mqh1Blob, commitmentHex });
  }
  return result;
}

function parseLegacyV0ShareCode(raw: string): {
  index: number;
  bytes: Uint8Array;
} {
  const match = /^MVL1-(\d+)-([A-Za-z0-9_-]+)$/.exec(raw.trim());
  if (!match) {
    throw new Error("Invalid Mulverse Legacy share code");
  }
  const index = Number(match[1]);
  const bytes = fromBase64Url(match[2] ?? "");
  if (
    !Number.isInteger(index) ||
    index < 1 ||
    index > 255 ||
    bytes.length === 0
  ) {
    throw new Error("Malformed legacy v0 share code");
  }
  return { index, bytes };
}

/**
 * Reconstructs the secret from >= threshold `MSPQV-SH1-...` shares (or legacy
 * read-only `MVL1-...` shares during migration) via branchless `GF(256)` Lagrange.
 */
export async function combineShareCodes(codes: string[]): Promise<Uint8Array> {
  if (codes.length < 2) {
    throw new Error("At least 2 shares are required");
  }
  const trimmed = codes.map((c) => c.trim());
  const isV0 = trimmed.every((c) => c.startsWith("MVL1-"));

  if (!isV0) {
    const native = getNativeMsPqv();
    if (native) {
      const recoveredB64 = await native.shamirCombineCodes(trimmed);
      return fromBase64(recoveredB64);
    }
  }

  let parsed: Array<{ index: number; bytes: Uint8Array }>;
  if (isV0) {
    parsed = trimmed.map(parseLegacyV0ShareCode);
  } else {
    const decoded = await Promise.all(trimmed.map(decodeShareCode));
    const shares = decoded.map(decodeMqh1Blob);
    const first = shares[0];
    if (!first) throw new Error("Missing share");
    if (shares.length < first.threshold) {
      throw new Error(`At least ${first.threshold} shares are required`);
    }
    for (const s of shares) {
      if (
        s.threshold !== first.threshold ||
        s.totalShares !== first.totalShares ||
        !ctEqual(s.shareId, first.shareId)
      ) {
        throw new Error("Mismatched MQH1 share set");
      }
    }
    parsed = shares.map((s) => ({ index: s.shareIndex, bytes: s.shareBytes }));
  }

  const first = parsed[0];
  if (!first) throw new Error("Missing share");
  const len = first.bytes.length;
  const seen = new Set<number>();
  for (const p of parsed) {
    if (p.bytes.length !== len) throw new Error("Mismatched share lengths");
    if (seen.has(p.index)) throw new Error("Duplicate share index");
    seen.add(p.index);
  }

  const lagrange: number[] = [];
  for (let i = 0; i < parsed.length; i += 1) {
    const pi = parsed[i]!;
    let num = 1;
    let den = 1;
    for (let j = 0; j < parsed.length; j += 1) {
      if (i === j) continue;
      const pj = parsed[j]!;
      num = gfMul(num, pj.index);
      den = gfMul(den, pi.index ^ pj.index);
    }
    lagrange.push(gfMul(num, gfInv(den)));
  }

  const out = new Uint8Array(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx += 1) {
    let acc = 0;
    for (let i = 0; i < parsed.length; i += 1) {
      acc ^= gfMul(parsed[i]!.bytes[byteIdx] ?? 0, lagrange[i] ?? 0);
    }
    out[byteIdx] = acc;
  }
  return out;
}

// ---------------------------------------------------------------------------
// MQN1-Sym Authenticated Encryption (AES-256-GCM + HKDF-SHA-512 + Key Commit)
// ---------------------------------------------------------------------------

/**
 * Encrypts a vault or digital legacy payload using **MS-PQV v1 `MQN1-Sym`**
 * (`0x0201` AES-256-GCM + HKDF-SHA-512 + HMAC-SHA-256 Key Commitment +
 * optional Canonical Bucket Padding).
 */
export async function sealMqn1Sym(
  symKey: Uint8Array,
  keyId: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(),
  bucketPadding = true,
): Promise<Uint8Array> {
  if (symKey.length !== 32) throw new Error("symKey must be 32 bytes");
  if (keyId.length !== 8) throw new Error("keyId must be 8 bytes");

  const usePad = bucketPadding && plaintext.length <= MAX_BUCKET_PLAINTEXT;
  const native = getNativeMsPqv();
  if (native) {
    const envB64 = await native.sealSym(
      toBase64(symKey),
      toBase64(keyId),
      toBase64(plaintext),
      toBase64(aad),
      SUITE_MQN1_SYM_AES256GCM,
      usePad,
    );
    return fromBase64(envB64);
  }

  const body = usePad ? bucketPad(plaintext) : plaintext;
  const flags = usePad ? FLAG_BUCKET_PADDED : 0;
  const salt = Crypto.getRandomBytes(32);

  const header = concatBytes(
    MAGIC_MQN1,
    new Uint8Array([PROTOCOL_VERSION]),
    u16Be(SUITE_MQN1_SYM_AES256GCM),
    u16Be(flags),
    keyId,
    salt,
  );
  const aadHash = await sha256(aad);
  const hdrHash = await sha256(header);
  const okm = await hkdfSha512(
    symKey,
    hdrHash,
    concatBytes(DOM_MQN1_SYM_KDF, header, aadHash),
    76, // enc_key(32) + commit_key(32) + aes_gcm_nonce(12)
  );
  const encKey = okm.slice(0, 32);
  const commitKey = okm.slice(32, 64);
  const nonce = okm.slice(64, 76);

  const aesKey = await getSubtle().importKey(
    "raw",
    encKey as BufferSource,
    "AES-GCM",
    false,
    ["encrypt"],
  );
  const ctBuf = await getSubtle().encrypt(
    {
      name: "AES-GCM",
      iv: nonce as BufferSource,
      additionalData: concatBytes(header, aad) as BufferSource,
      tagLength: 128,
    },
    aesKey,
    body as BufferSource,
  );
  const ctAndTag = new Uint8Array(ctBuf);
  const commitment = await hmacSha256(
    commitKey,
    concatBytes(
      DOM_MQN1_COMMIT,
      header,
      aadHash,
      u32Be(ctAndTag.length),
      ctAndTag,
    ),
  );

  return concatBytes(header, u32Be(ctAndTag.length), ctAndTag, commitment);
}

/**
 * Authenticates and decrypts an **MS-PQV v1 `MQN1-Sym`** (`0x0201`) envelope.
 * Verifies Key Commitment BEFORE AEAD decryption and Canonical Bucket Padding
 * strictly AFTER AEAD decryption, throwing a single uniform error on any failure.
 */
export async function openMqn1Sym(
  symKey: Uint8Array,
  envelope: Uint8Array,
  aad: Uint8Array = new Uint8Array(),
  expectedKeyId?: Uint8Array,
): Promise<Uint8Array> {
  if (symKey.length !== 32) throw new Error("symKey must be 32 bytes");
  const native = getNativeMsPqv();
  if (native) {
    try {
      const plainB64 = await native.openSym(
        toBase64(symKey),
        toBase64(envelope),
        expectedKeyId ? toBase64(expectedKeyId) : null,
        toBase64(aad),
        "mulverse_vault",
      );
      return fromBase64(plainB64);
    } catch {
      throw new Error("decryption failed");
    }
  }
  if (envelope.length < 101 || !ctEqual(envelope.slice(0, 4), MAGIC_MQN1)) {
    throw new Error("decryption failed");
  }
  const version = envelope[4] ?? 0;
  const suiteId = readU16Be(envelope, 5);
  const flags = readU16Be(envelope, 7);
  if (
    version !== PROTOCOL_VERSION ||
    suiteId !== SUITE_MQN1_SYM_AES256GCM ||
    (flags & ~FLAG_BUCKET_PADDED) !== 0
  ) {
    throw new Error("decryption failed");
  }
  const keyId = envelope.slice(9, 17);
  if (expectedKeyId && !ctEqual(keyId, expectedKeyId)) {
    throw new Error("decryption failed");
  }
  const header = envelope.slice(0, 49);
  const ctLen = readU32Be(envelope, 49);
  if (ctLen < 16 || envelope.length !== 53 + ctLen + 32) {
    throw new Error("decryption failed");
  }
  const ctAndTag = envelope.slice(53, 53 + ctLen);
  const commitment = envelope.slice(53 + ctLen, 53 + ctLen + 32);

  const aadHash = await sha256(aad);
  const hdrHash = await sha256(header);
  const okm = await hkdfSha512(
    symKey,
    hdrHash,
    concatBytes(DOM_MQN1_SYM_KDF, header, aadHash),
    76,
  );
  const encKey = okm.slice(0, 32);
  const commitKey = okm.slice(32, 64);
  const nonce = okm.slice(64, 76);

  const expectedCommit = await hmacSha256(
    commitKey,
    concatBytes(
      DOM_MQN1_COMMIT,
      header,
      aadHash,
      u32Be(ctAndTag.length),
      ctAndTag,
    ),
  );
  if (!ctEqual(expectedCommit, commitment)) {
    throw new Error("decryption failed");
  }

  let body: Uint8Array;
  try {
    const aesKey = await getSubtle().importKey(
      "raw",
      encKey as BufferSource,
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const plainBuf = await getSubtle().decrypt(
      {
        name: "AES-GCM",
        iv: nonce as BufferSource,
        additionalData: concatBytes(header, aad) as BufferSource,
        tagLength: 128,
      },
      aesKey,
      ctAndTag as BufferSource,
    );
    body = new Uint8Array(plainBuf);
  } catch {
    throw new Error("decryption failed");
  }

  return (flags & FLAG_BUCKET_PADDED) !== 0 ? bucketUnpad(body) : body;
}

// ---------------------------------------------------------------------------
// High-Level Legacy Wrapper (All New Writes = MS-PQV v1 MQN1-Sym)
// ---------------------------------------------------------------------------

const LEGACY_KEY_ID = new Uint8Array([
  0x4d, 0x53, 0x4c, 0x47, 0x00, 0x00, 0x00, 0x01,
]);
// Legacy pre-canonical-AAD snapshot context retained ONLY for read-only migration.
const LEGACY_PAYLOAD_AAD_V0 = ENC.encode("mulverse-safe|legacy-snapshot|v1");

export async function wrapLegacyPayload(
  plaintextJson: string,
  legacyKey: Uint8Array,
  aad: Uint8Array,
): Promise<{ ciphertext: string; nonce: string }> {
  if (aad.length === 0) {
    throw new Error("Canonical legacy snapshot AAD is required");
  }
  const plainBytes = ENC.encode(plaintextJson);
  const useBucketPadding = plainBytes.length <= MAX_BUCKET_PLAINTEXT;
  const envelope = await sealMqn1Sym(
    legacyKey,
    LEGACY_KEY_ID,
    plainBytes,
    aad,
    useBucketPadding,
  );
  return {
    ciphertext: `MQN1:${toBase64(envelope)}`,
    nonce: "mqn1-embedded",
  };
}

/**
 * Unwraps a Digital Legacy snapshot. Supports MS-PQV v1 `MQN1:...` envelopes
 * bound to the canonical `LegacySnapshotAad` (with a read-only migration
 * fallback for old fixed-AAD `MQN1` objects), and retains a read-only
 * decrypt-only migration path for legacy v0 packages.
 */
export async function unwrapLegacyPayload(
  ciphertextField: string,
  nonce: string,
  legacyKey: Uint8Array,
  aad: Uint8Array,
): Promise<string> {
  if (ciphertextField.startsWith("MQN1:")) {
    const envelope = fromBase64(ciphertextField.slice("MQN1:".length));
    try {
      const plain = await openMqn1Sym(legacyKey, envelope, aad, LEGACY_KEY_ID);
      return DEC.decode(plain);
    } catch (err) {
      // Read-only migration fallback for pre-canonical-AAD snapshots.
      if (ctEqual(aad, LEGACY_PAYLOAD_AAD_V0)) throw err;
      try {
        const plain = await openMqn1Sym(
          legacyKey,
          envelope,
          LEGACY_PAYLOAD_AAD_V0,
          LEGACY_KEY_ID,
        );
        return DEC.decode(plain);
      } catch {
        throw err;
      }
    }
  }
  return unwrapLegacyV0ForMigrationOnly(ciphertextField, nonce, legacyKey);
}

/**
 * Decode and verify entered recovery shares against the owner-signed manifest
 * commitments before combining them. Rejects duplicate indices, wrong share
 * set metadata, and any server-side share substitution.
 */
export async function verifyLegacyShareCommitments(
  codes: string[],
  manifestThreshold: number,
  manifestTotalShares: number,
  shareCommitments: number[][],
): Promise<Array<{ index: number; blob: Uint8Array }>> {
  if (codes.length < manifestThreshold) {
    throw new Error(
      `At least ${manifestThreshold} recovery shares are required`,
    );
  }
  if (
    shareCommitments.length !== manifestTotalShares ||
    shareCommitments.some((c) => c.length !== 32)
  ) {
    throw new Error("Manifest share commitments are malformed");
  }
  const decoded: Uint8Array[] = [];
  for (const code of codes) {
    const trimmed = code.trim();
    if (!trimmed) throw new Error("Recovery share is empty");
    decoded.push(
      trimmed.startsWith("MVL1-")
        ? (() => {
            throw new Error(
              "Legacy MVL1 shares are not commitment-verifiable; provide MSPQV-SH1 shares",
            );
          })()
        : await decodeShareCode(trimmed),
    );
  }
  const result: Array<{ index: number; blob: Uint8Array }> = [];
  const seen = new Set<number>();
  for (const blob of decoded) {
    const parsed = decodeMqh1Blob(blob);
    if (
      parsed.threshold !== manifestThreshold ||
      parsed.totalShares !== manifestTotalShares
    ) {
      throw new Error("Recovery share threshold/total does not match manifest");
    }
    if (parsed.shareIndex < 1 || parsed.shareIndex > manifestTotalShares) {
      throw new Error("Recovery share index out of range");
    }
    if (seen.has(parsed.shareIndex)) {
      throw new Error(`Duplicate recovery share index ${parsed.shareIndex}`);
    }
    seen.add(parsed.shareIndex);
    const commitmentHex = await computeShareCommitmentHex(blob);
    const expected = Uint8Array.from(
      shareCommitments[parsed.shareIndex - 1] ?? [],
    );
    if (!ctEqual(fromHex(commitmentHex), expected)) {
      throw new Error(
        "Recovery share commitment mismatch against signed manifest",
      );
    }
    result.push({ index: parsed.shareIndex, blob });
  }
  return result;
}

function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("Invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * READ-ONLY MIGRATION ONLY: decrypts pre-MS-PQV v0 legacy snapshots created
 * before the protocol upgrade. NEVER used for new writes.
 */
async function unwrapLegacyV0ForMigrationOnly(
  ciphertextWithMac: string,
  nonce: string,
  legacyKey: Uint8Array,
): Promise<string> {
  const [cipherB64, mac] = ciphertextWithMac.split(".");
  if (!cipherB64 || !mac) {
    throw new Error("decryption failed");
  }
  const keyB64 = toBase64Url(legacyKey);
  const expectedMac = await Crypto.digestStringAsync(
    Crypto.CryptoDigestAlgorithm.SHA256,
    `${keyB64}:${nonce}:${cipherB64}`,
  );
  if (!ctEqual(ENC.encode(expectedMac.slice(0, 24)), ENC.encode(mac))) {
    throw new Error("decryption failed");
  }
  const cipherBytes = fromBase64Url(cipherB64);
  const plainBytes = new Uint8Array(cipherBytes.length);
  let offset = 0;
  let counter = 0;
  while (offset < cipherBytes.length) {
    const blockHex = await Crypto.digestStringAsync(
      Crypto.CryptoDigestAlgorithm.SHA256,
      `${keyB64}:${nonce}:${counter}`,
    );
    for (let i = 0; i < 32 && offset < cipherBytes.length; i += 1) {
      const kByte = Number.parseInt(blockHex.slice(i * 2, i * 2 + 2), 16);
      plainBytes[offset] = (cipherBytes[offset] ?? 0) ^ kByte;
      offset += 1;
    }
    counter += 1;
  }
  return DEC.decode(plainBytes);
}
