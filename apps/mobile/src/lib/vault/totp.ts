/**
 * @module @safe/mobile/lib/vault/totp
 *
 * RFC 6238 TOTP generator and otpauth:// URI parser (Google Authenticator compatible).
 */

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[\s=-]/g, "");
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]!);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(bytes);
}

function sha1(data: Uint8Array): Uint8Array {
  const len = data.length;
  const bitLen = len * 8;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);
  const rotl = (n: number, s: number) => (n << s) | (n >>> (32 - s));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl(w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!, 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotl(a, 5) + f + e + k + w[i]!) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const out = new Uint8Array(20);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  return out;
}

function hmacSha1(key: Uint8Array, message: Uint8Array): Uint8Array {
  const blockSize = 64;
  const k = key.length > blockSize ? sha1(key) : key;
  const oPad = new Uint8Array(blockSize).fill(0x5c);
  const iPad = new Uint8Array(blockSize).fill(0x36);

  for (let i = 0; i < k.length; i++) {
    oPad[i]! ^= k[i]!;
    iPad[i]! ^= k[i]!;
  }

  const inner = new Uint8Array(blockSize + message.length);
  inner.set(iPad);
  inner.set(message, blockSize);
  const innerHash = sha1(inner);

  const outer = new Uint8Array(blockSize + innerHash.length);
  outer.set(oPad);
  outer.set(innerHash, blockSize);
  return sha1(outer);
}

export interface TotpResult {
  code: string;
  remainingSeconds: number;
  period: number;
}

export function generateTotp(
  secretBase32: string,
  options: { digits?: number; period?: number; timestampMs?: number } = {},
): TotpResult {
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const nowSec = Math.floor((options.timestampMs ?? Date.now()) / 1000);
  const counter = Math.floor(nowSec / period);
  const remainingSeconds = period - (nowSec % period);

  const key = base32Decode(secretBase32);
  if (key.length === 0) {
    return { code: "000000", remainingSeconds, period };
  }

  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const digest = hmacSha1(key, counterBytes);
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);

  const otp = binary % 10 ** digits;
  return {
    code: otp.toString().padStart(digits, "0"),
    remainingSeconds,
    period,
  };
}

export interface ParsedOtpAuth {
  issuer: string;
  account: string;
  secret: string;
  digits: number;
  period: number;
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuth | null {
  try {
    const trimmed = uri.trim();
    if (!trimmed.toLowerCase().startsWith("otpauth://totp/")) {
      return null;
    }
    const parsed = new URL(trimmed);
    const secret = parsed.searchParams.get("secret")?.trim();
    if (!secret || base32Decode(secret).length === 0) {
      return null;
    }

    const rawLabel = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
    const colonIdx = rawLabel.indexOf(":");
    const labelIssuer = colonIdx > 0 ? rawLabel.slice(0, colonIdx).trim() : "";
    const account =
      colonIdx > 0 ? rawLabel.slice(colonIdx + 1).trim() : rawLabel.trim();

    const issuer =
      parsed.searchParams.get("issuer")?.trim() || labelIssuer || "Account";
    const digits = Number(parsed.searchParams.get("digits") || "6") || 6;
    const period = Number(parsed.searchParams.get("period") || "30") || 30;

    return {
      issuer,
      account: account || issuer,
      secret: secret.toUpperCase().replace(/\s+/g, ""),
      digits: Math.min(Math.max(digits, 6), 8),
      period: Math.min(Math.max(period, 15), 120),
    };
  } catch {
    return null;
  }
}
