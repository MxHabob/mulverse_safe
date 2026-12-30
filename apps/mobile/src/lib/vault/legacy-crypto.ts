import * as Crypto from "expo-crypto";

// GF(2^8) arithmetic with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11b;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255] ?? 0;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[(GF_LOG[a] ?? 0) + (GF_LOG[b] ?? 0)] ?? 0;
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error("Division by zero in GF(256)");
  if (a === 0) return 0;
  const diff = (GF_LOG[a] ?? 0) - (GF_LOG[b] ?? 0) + 255;
  return GF_EXP[diff % 255] ?? 0;
}

function evalPoly(coeffs: Uint8Array, x: number): number {
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = gfMul(acc, x) ^ (coeffs[i] ?? 0);
  }
  return acc;
}

export interface LegacyShare {
  index: number;
  code: string;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array {
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Splits a 32-byte secret into `totalShares` using Shamir's Secret Sharing (k-of-n).
 */
export function splitSecret(
  secret: Uint8Array,
  totalShares = 3,
  threshold = 2,
): LegacyShare[] {
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new Error("Invalid Shamir threshold or share count");
  }

  const shares: Uint8Array[] = Array.from(
    { length: totalShares },
    () => new Uint8Array(secret.length),
  );

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx += 1) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx] ?? 0;
    const randomCoeffs = Crypto.getRandomBytes(threshold - 1);
    for (let c = 1; c < threshold; c += 1) {
      coeffs[c] = randomCoeffs[c - 1] ?? 1;
    }

    for (let s = 0; s < totalShares; s += 1) {
      const shareBuf = shares[s];
      if (shareBuf) {
        shareBuf[byteIdx] = evalPoly(coeffs, s + 1);
      }
    }
  }

  return shares.map((bytes, idx) => ({
    index: idx + 1,
    code: `MVL1-${idx + 1}-${toBase64Url(bytes)}`,
  }));
}

export function parseShareCode(raw: string): {
  index: number;
  bytes: Uint8Array;
} {
  const trimmed = raw.trim();
  const match = /^MVL1-(\d+)-([A-Za-z0-9_-]+)$/.exec(trimmed);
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
    throw new Error("Malformed legacy share index or payload");
  }
  return { index, bytes };
}

/**
 * Reconstructs the original secret from >= threshold shares via Lagrange interpolation at x=0.
 */
export function combineShareCodes(codes: string[]): Uint8Array {
  const parsed = codes.map(parseShareCode);
  if (parsed.length < 2) {
    throw new Error("At least 2 shares are required");
  }
  const first = parsed[0];
  if (!first) throw new Error("Missing share");
  const len = first.bytes.length;
  const seen = new Set<number>();
  for (const p of parsed) {
    if (p.bytes.length !== len) {
      throw new Error("Mismatched share lengths");
    }
    if (seen.has(p.index)) {
      throw new Error("Duplicate share provided");
    }
    seen.add(p.index);
  }

  const out = new Uint8Array(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx += 1) {
    let value = 0;
    for (let i = 0; i < parsed.length; i += 1) {
      const pi = parsed[i];
      if (!pi) continue;
      let num = 1;
      let den = 1;
      for (let j = 0; j < parsed.length; j += 1) {
        if (i === j) continue;
        const pj = parsed[j];
        if (!pj) continue;
        num = gfMul(num, pj.index);
        den = gfMul(den, pi.index ^ pj.index);
      }
      const lagrange = gfDiv(num, den);
      value ^= gfMul(pi.bytes[byteIdx] ?? 0, lagrange);
    }
    out[byteIdx] = value;
  }
  return out;
}

async function deriveKeystream(
  keyBytes: Uint8Array,
  nonceHex: string,
  length: number,
): Promise<Uint8Array> {
  const keyHex = toBase64Url(keyBytes);
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  while (offset < length) {
    const blockHex = await Crypto.digestStringAsync(
      Crypto.CryptoDigestAlgorithm.SHA256,
      `${keyHex}:${nonceHex}:${counter}`,
    );
    for (let i = 0; i < 32 && offset < length; i += 1) {
      out[offset] = Number.parseInt(blockHex.slice(i * 2, i * 2 + 2), 16);
      offset += 1;
    }
    counter += 1;
  }
  return out;
}

export async function wrapLegacyPayload(
  plaintextJson: string,
  legacyKey: Uint8Array,
): Promise<{ ciphertext: string; nonce: string }> {
  const nonceBytes = Crypto.getRandomBytes(16);
  const nonce = toBase64Url(nonceBytes);
  const plainBytes = new TextEncoder().encode(plaintextJson);
  const stream = await deriveKeystream(legacyKey, nonce, plainBytes.length);
  const cipher = new Uint8Array(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i += 1) {
    cipher[i] = (plainBytes[i] ?? 0) ^ (stream[i] ?? 0);
  }
  const mac = await Crypto.digestStringAsync(
    Crypto.CryptoDigestAlgorithm.SHA256,
    `${toBase64Url(legacyKey)}:${nonce}:${toBase64Url(cipher)}`,
  );
  return {
    ciphertext: `${toBase64Url(cipher)}.${mac.slice(0, 24)}`,
    nonce,
  };
}

export async function unwrapLegacyPayload(
  ciphertextWithMac: string,
  nonce: string,
  legacyKey: Uint8Array,
): Promise<string> {
  const [cipherB64, mac] = ciphertextWithMac.split(".");
  if (!cipherB64 || !mac) {
    throw new Error("Invalid wrapped legacy payload");
  }
  const expectedMac = await Crypto.digestStringAsync(
    Crypto.CryptoDigestAlgorithm.SHA256,
    `${toBase64Url(legacyKey)}:${nonce}:${cipherB64}`,
  );
  if (expectedMac.slice(0, 24) !== mac) {
    throw new Error("Legacy key verification failed");
  }
  const cipherBytes = fromBase64Url(cipherB64);
  const stream = await deriveKeystream(legacyKey, nonce, cipherBytes.length);
  const plainBytes = new Uint8Array(cipherBytes.length);
  for (let i = 0; i < cipherBytes.length; i += 1) {
    plainBytes[i] = (cipherBytes[i] ?? 0) ^ (stream[i] ?? 0);
  }
  return new TextDecoder().decode(plainBytes);
}
