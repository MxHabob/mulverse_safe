export interface ParsedRecoveryKitJson {
  vaultId: string;
  keyVersion: number;
  recoveryEnvelopeB64: string;
}

export interface RecoveryKitFormInput {
  envelope: string;
  vaultId: string;
  keyVersion: string;
}

export interface ResolvedRecoveryKit {
  recoveryEnvelopeB64: string;
  vaultId: string;
  keyVersion: number;
}

function parsePositiveInteger(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isInteger(value) && value >= 1 ? value : null;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number.parseInt(value.trim(), 10);
    return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : null;
  }
  return null;
}

export function parseRecoveryKitJson(
  input: string,
): ParsedRecoveryKitJson | null {
  const trimmed = input.replace(/^\uFEFF/, "").trim();
  if (!trimmed.startsWith("{")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const record = parsed as Record<string, unknown>;
  const vaultId =
    typeof record.vaultId === "string" ? record.vaultId.trim() : "";
  const recoveryEnvelopeB64 =
    typeof record.recoveryEnvelopeB64 === "string"
      ? record.recoveryEnvelopeB64.trim()
      : "";
  const keyVersion = parsePositiveInteger(record.keyVersion);
  if (!vaultId || !recoveryEnvelopeB64 || keyVersion === null) return null;
  return { vaultId, keyVersion, recoveryEnvelopeB64 };
}

export function resolveRecoveryKitForm(
  input: RecoveryKitFormInput,
): ResolvedRecoveryKit | null {
  const trimmedEnvelope = input.envelope.replace(/^\uFEFF/, "").trim();
  const looksLikeJson = trimmedEnvelope.startsWith("{");
  const parsed = parseRecoveryKitJson(input.envelope);
  if (looksLikeJson && !parsed) return null;

  const recoveryEnvelopeB64 = parsed?.recoveryEnvelopeB64 ?? trimmedEnvelope;
  const vaultId = parsed?.vaultId ?? input.vaultId.trim();
  const keyVersion =
    parsed?.keyVersion ?? parsePositiveInteger(input.keyVersion.trim());
  if (!recoveryEnvelopeB64 || !vaultId || keyVersion === null) return null;
  return { recoveryEnvelopeB64, vaultId, keyVersion };
}

// ---------------------------------------------------------------------------
// MS-PQV v1 Account Secret Key (ASK) helpers (MSPQV-AK1-...)
// ---------------------------------------------------------------------------

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ASK_CHECKSUM_DOMAIN = new TextEncoder().encode("MS-PQV-v1|ask-checksum|");
const ASK_PREFIX_GROUPED = "MSPQV-AK1";
const ASK_PREFIX_NORMALIZED = "MSPQVAK1";

function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  try {
    const subtle = globalThis.crypto?.subtle;
    if (subtle) {
      const digest = await subtle.digest("SHA-256", data as BufferSource);
      return new Uint8Array(digest);
    }
  } catch {
    // Fall through to Expo native digest when crypto.subtle is unavailable.
  }
  const Crypto = await import("expo-crypto");
  const digest = await Crypto.digest(
    Crypto.CryptoDigestAlgorithm.SHA256,
    data as BufferSource,
  );
  return new Uint8Array(digest);
}

function base32EncodeNoPad(data: Uint8Array): string {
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

function base32DecodeNoPad(input: string): Uint8Array {
  const rem = input.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw new Error("Invalid Base32 length in Account Secret Key");
  }
  const out: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    let val: number;
    if (code >= 65 && code <= 90) {
      val = code - 65; // 'A'..'Z'
    } else if (code >= 50 && code <= 55) {
      val = code - 50 + 26; // '2'..'7'
    } else {
      throw new Error("Invalid Base32 character in Account Secret Key");
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      out.push((buffer >>> bitsLeft) & 0xff);
    }
  }
  if (bitsLeft > 0 && (buffer & ((1 << bitsLeft) - 1)) !== 0) {
    throw new Error("Non-canonical trailing bits in Account Secret Key");
  }
  return new Uint8Array(out);
}

function formatGroupedCode(prefix: string, b32: string): string {
  const groups: string[] = [prefix];
  for (let i = 0; i < b32.length; i += 4) {
    groups.push(b32.slice(i, i + 4));
  }
  return groups.join("-");
}

function normalizeCodeInput(input: string): string {
  return input.replace(/[\s-]+/g, "").toUpperCase();
}

async function computeAskChecksum(ask: Uint8Array): Promise<Uint8Array> {
  const payload = new Uint8Array(ASK_CHECKSUM_DOMAIN.length + ask.length);
  payload.set(ASK_CHECKSUM_DOMAIN, 0);
  payload.set(ask, ASK_CHECKSUM_DOMAIN.length);
  const digest = await sha256Bytes(payload);
  return digest.slice(0, 4);
}

export async function encodeAccountSecretKey(ask: Uint8Array): Promise<string> {
  if (ask.length !== 32) {
    throw new Error("Account Secret Key must be exactly 32 bytes");
  }
  const checksum = await computeAskChecksum(ask);
  const raw = new Uint8Array(36);
  raw.set(ask, 0);
  raw.set(checksum, 32);
  return formatGroupedCode(ASK_PREFIX_GROUPED, base32EncodeNoPad(raw));
}

export async function decodeAccountSecretKey(
  code: string,
): Promise<Uint8Array> {
  const normalized = normalizeCodeInput(code);
  if (!normalized.startsWith(ASK_PREFIX_NORMALIZED)) {
    throw new Error("Account Secret Key code must start with MSPQV-AK1-");
  }
  const body = normalized.slice(ASK_PREFIX_NORMALIZED.length);
  if (body.length !== 58) {
    throw new Error("Invalid Account Secret Key code length");
  }
  const raw = base32DecodeNoPad(body);
  if (raw.length !== 36) {
    throw new Error("Invalid decoded Account Secret Key length");
  }
  const ask = raw.slice(0, 32);
  const checksum = raw.slice(32, 36);
  const expected = await computeAskChecksum(ask);
  if (!ctEqual(checksum, expected)) {
    throw new Error("Account Secret Key checksum mismatch");
  }
  return ask;
}

export async function parseOptionalAccountSecretKey(
  input: string,
): Promise<Uint8Array | null> {
  const trimmed = input.trim();
  if (!trimmed) return null;

  const normalized = normalizeCodeInput(trimmed);
  if (normalized.startsWith(ASK_PREFIX_NORMALIZED)) {
    return decodeAccountSecretKey(trimmed);
  }

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      out[i] = Number.parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  try {
    const decoded = atob(trimmed);
    if (decoded.length === 32) {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i += 1) {
        out[i] = decoded.charCodeAt(i);
      }
      return out;
    }
  } catch {
    // Fall through to validation error below.
  }

  throw new Error(
    "Invalid Account Secret Key. Use an MSPQV-AK1-... code, 64-char hex, or 32-byte Base64.",
  );
}
