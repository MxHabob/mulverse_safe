"""MS-PQV v1 Constant-Time Shamir Secret Sharing over GF(256): MQH1 (Section 10).

- Branchless, lookup-table-free GF(2^8) multiplication and multiplicative
  inversion (a^254) using the AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
- Canonical MQH1 share format, per-share SHA-256 commitments (for MQG1-signed
  LegacyPolicyManifest), and printable checksummed codes (MSPQV-SH1-...).
- Plaintext MQH1 shares MUST NEVER be stored on any server; wrap in MQN1-KEM
  for heirs or print offline.
"""

from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass

from .errors import InvalidFormat
from .kdf import ct_eq, sha256
from .suites import (
    DOM_SHAMIR_COMMIT,
    DOM_SHARE_CHECKSUM,
    MAGIC_MQH1,
    PROTOCOL_VERSION,
    reject_if_reserved,
)

SHARE_MAGIC = MAGIC_MQH1
MIN_SECRET_LEN = 16
MAX_SECRET_LEN = 1024
SHARE_ID_LEN = 16
_SHARE_HEADER_LEN = 4 + 1 + 1 + 1 + 1 + 2 + SHARE_ID_LEN  # 26 B


def gf_mul(a: int, b: int) -> int:
    """Branchless, table-free GF(256) multiplication modulo 0x11b."""
    a &= 0xFF
    b &= 0xFF
    acc = 0
    for i in range(8):
        bit_mask = (-((b >> i) & 1)) & 0xFF
        acc ^= a & bit_mask
        hi_mask = (-((a >> 7) & 1)) & 0xFF
        a = ((a << 1) & 0xFF) ^ (0x1B & hi_mask)
    return acc


def gf_inv(a: int) -> int:
    """Branchless, table-free GF(256) inverse a^254 (returns 0 for a == 0)."""
    a &= 0xFF
    a2 = gf_mul(a, a)
    a3 = gf_mul(a2, a)
    a6 = gf_mul(a3, a3)
    a12 = gf_mul(a6, a6)
    a15 = gf_mul(a12, a3)
    a30 = gf_mul(a15, a15)
    a60 = gf_mul(a30, a30)
    a120 = gf_mul(a60, a60)
    a240 = gf_mul(a120, a120)
    a252 = gf_mul(a240, a12)
    return gf_mul(a252, a2)


def _eval_poly(coeffs: bytes, x: int) -> int:
    acc = 0
    for i in range(len(coeffs) - 1, -1, -1):
        acc = gf_mul(acc, x) ^ coeffs[i]
    return acc


@dataclass(frozen=True)
class ShamirShare:
    threshold: int
    total_shares: int
    share_index: int
    share_id: bytes
    share_bytes: bytes

    def encode(self) -> bytes:
        if not (2 <= self.threshold <= self.total_shares <= 255):
            raise ValueError("invalid Shamir threshold/total_shares")
        if not (1 <= self.share_index <= self.total_shares):
            raise ValueError("share_index must be in 1..=total_shares")
        if len(self.share_id) != SHARE_ID_LEN:
            raise ValueError("share_id must be 16 bytes")
        if not (MIN_SECRET_LEN <= len(self.share_bytes) <= MAX_SECRET_LEN):
            raise ValueError("secret_len outside 16..=1024 bytes")
        return (
            SHARE_MAGIC
            + struct.pack(
                ">BBBBH",
                PROTOCOL_VERSION,
                self.threshold,
                self.total_shares,
                self.share_index,
                len(self.share_bytes),
            )
            + self.share_id
            + self.share_bytes
        )

    @classmethod
    def decode(cls, blob: bytes) -> "ShamirShare":
        blob = bytes(blob)
        if len(blob) >= 4:
            reject_if_reserved(blob[:4])
        if len(blob) < _SHARE_HEADER_LEN or blob[:4] != SHARE_MAGIC:
            raise InvalidFormat("invalid MQH1 magic or length")
        version, threshold, total_shares, share_index, secret_len = struct.unpack_from(
            ">BBBBH", blob, 4
        )
        if version != PROTOCOL_VERSION:
            raise InvalidFormat("unsupported MQH1 version")
        if not (2 <= threshold <= total_shares <= 255):
            raise InvalidFormat("invalid MQH1 threshold or total_shares")
        if not (1 <= share_index <= total_shares):
            raise InvalidFormat("invalid MQH1 share_index")
        if not (MIN_SECRET_LEN <= secret_len <= MAX_SECRET_LEN):
            raise InvalidFormat("invalid MQH1 secret_len")
        if len(blob) != _SHARE_HEADER_LEN + secret_len:
            raise InvalidFormat("MQH1 length mismatch or trailing bytes")
        return cls(
            threshold=threshold,
            total_shares=total_shares,
            share_index=share_index,
            share_id=blob[10:26],
            share_bytes=blob[26:],
        )

    def commitment(self) -> bytes:
        return share_commitment(self.encode())


def share_commitment(mqh1_blob: bytes) -> bytes:
    """Domain-separated 32-byte commitment bound into MQG1 LegacyPolicyManifest."""
    ShamirShare.decode(mqh1_blob)
    return sha256(DOM_SHAMIR_COMMIT + bytes(mqh1_blob))


def _split_secret_internal(
    secret: bytes,
    *,
    threshold: int,
    total_shares: int,
    share_id_override: bytes | None = None,
    coeffs_override: bytes | None = None,
) -> list[bytes]:
    secret = bytes(secret)
    if not (MIN_SECRET_LEN <= len(secret) <= MAX_SECRET_LEN):
        raise ValueError(f"secret length must be in {MIN_SECRET_LEN}..={MAX_SECRET_LEN}")
    if not (2 <= threshold <= total_shares <= 255):
        raise ValueError("require 2 <= threshold <= total_shares <= 255")

    share_id = bytes(share_id_override) if share_id_override is not None else os.urandom(SHARE_ID_LEN)
    if len(share_id) != SHARE_ID_LEN:
        raise ValueError("share_id must be 16 bytes")

    needed_rand = len(secret) * (threshold - 1)
    if coeffs_override is not None:
        if len(coeffs_override) != needed_rand:
            raise ValueError("invalid testkit Shamir coefficients length")
        rand_bytes = bytes(coeffs_override)
    else:
        rand_bytes = os.urandom(needed_rand)

    outputs = [bytearray(len(secret)) for _ in range(total_shares)]
    r_pos = 0
    for byte_idx in range(len(secret)):
        coeffs = bytes((secret[byte_idx],)) + rand_bytes[r_pos:r_pos + (threshold - 1)]
        r_pos += threshold - 1
        for s_idx in range(total_shares):
            outputs[s_idx][byte_idx] = _eval_poly(coeffs, s_idx + 1)

    return [
        ShamirShare(
            threshold=threshold,
            total_shares=total_shares,
            share_index=s_idx + 1,
            share_id=share_id,
            share_bytes=bytes(outputs[s_idx]),
        ).encode()
        for s_idx in range(total_shares)
    ]


def split_secret(
    secret: bytes,
    *,
    threshold: int = 2,
    total_shares: int = 3,
) -> list[bytes]:
    """Split secret into n canonical MQH1 share blobs (k-of-n, OS CSPRNG)."""
    return _split_secret_internal(
        secret,
        threshold=threshold,
        total_shares=total_shares,
        share_id_override=None,
        coeffs_override=None,
    )


def combine_shares(share_blobs: list[bytes]) -> bytes:
    """Reconstruct secret from >= threshold canonical MQH1 shares via GF(256) Lagrange."""
    if not share_blobs:
        raise InvalidFormat("no shares provided")
    parsed = [ShamirShare.decode(b) for b in share_blobs]
    first = parsed[0]
    if len(parsed) < first.threshold:
        raise InvalidFormat(
            f"insufficient shares: need at least {first.threshold}, got {len(parsed)}"
        )

    seen_indices: set[int] = set()
    for s in parsed:
        if (
            s.threshold != first.threshold
            or s.total_shares != first.total_shares
            or len(s.share_bytes) != len(first.share_bytes)
            or not ct_eq(s.share_id, first.share_id)
        ):
            raise InvalidFormat("mismatched Shamir share metadata or share_id")
        if s.share_index in seen_indices:
            raise InvalidFormat("duplicate share_index")
        seen_indices.add(s.share_index)

    # Use exactly `threshold` shares (or all distinct valid shares; identical for valid split)
    xs = [s.share_index for s in parsed]
    secret_len = len(first.share_bytes)
    out = bytearray(secret_len)

    # Precompute Lagrange basis coefficients at x = 0: L_i(0) = prod_{j!=i} x_j / (x_i ^ x_j)
    lagrange = []
    for i, xi in enumerate(xs):
        num = 1
        den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = gf_mul(num, xj)
            den = gf_mul(den, xi ^ xj)
        lagrange.append(gf_mul(num, gf_inv(den)))

    for byte_idx in range(secret_len):
        val = 0
        for s, li in zip(parsed, lagrange):
            val ^= gf_mul(s.share_bytes[byte_idx], li)
        out[byte_idx] = val

    return bytes(out)


def encode_share_code(mqh1_blob: bytes) -> str:
    """Encode an MQH1 share blob for offline paper/QR backup with 32-bit checksum."""
    ShamirShare.decode(mqh1_blob)
    raw = bytes(mqh1_blob)
    checksum = sha256(DOM_SHARE_CHECKSUM + raw)[:4]
    b32 = base64.b32encode(raw + checksum).decode("ascii").rstrip("=")
    groups = [b32[i:i + 4] for i in range(0, len(b32), 4)]
    return "MSPQV-SH1-" + "-".join(groups)


def decode_share_code(code: str) -> bytes:
    """Decode and checksum-verify an MSPQV-SH1 printable offline share code."""
    normalized = "".join(code.strip().split()).replace("-", "").upper()
    if not normalized.startswith("MSPQVSH1"):
        raise InvalidFormat("invalid MSPQV-SH1 prefix")
    body = normalized[len("MSPQVSH1"):]
    if not body:
        raise InvalidFormat("empty MSPQV-SH1 payload")
    padded = body + "=" * ((8 - (len(body) % 8)) % 8)
    try:
        raw = base64.b32decode(padded, casefold=False)
    except Exception as exc:
        raise InvalidFormat("invalid Base32 in MSPQV-SH1 code") from exc
    if base64.b32encode(raw).decode("ascii").rstrip("=") != body:
        raise InvalidFormat("non-canonical Base32 in MSPQV-SH1 code")
    if len(raw) < _SHARE_HEADER_LEN + MIN_SECRET_LEN + 4:
        raise InvalidFormat("MSPQV-SH1 payload too short")
    mqh1_blob, checksum = raw[:-4], raw[-4:]
    expected = sha256(DOM_SHARE_CHECKSUM + mqh1_blob)[:4]
    if not ct_eq(checksum, expected):
        raise InvalidFormat("MSPQV-SH1 checksum mismatch")
    ShamirShare.decode(mqh1_blob)
    return mqh1_blob
