"""Unified key derivation (HKDF-SHA-512, RFC 5869) and HMAC-SHA-256 helpers."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def ct_eq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def hkdf_sha512(ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA-512."""
    if length <= 0 or length > 255 * 64:
        raise ValueError("invalid HKDF-SHA-512 output length")
    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_header_bound_okm(
    ikm: bytes,
    header_bytes: bytes,
    aad_hash: bytes,
    label: bytes,
    length: int,
) -> bytes:
    """MS-PQV v1 header+AAD-bound HKDF-SHA-512 (Section 4)."""
    if len(aad_hash) != 32:
        raise ValueError("aad_hash must be 32 bytes")
    return hkdf_sha512(
        ikm=ikm,
        salt=sha256(header_bytes),
        info=label + header_bytes + aad_hash,
        length=length,
    )
