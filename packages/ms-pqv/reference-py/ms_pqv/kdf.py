"""Key derivation helpers with header binding (HKDF-SHA-512, RFC 5869)."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_material(secret: bytes, header: bytes, label: bytes, length: int = 64) -> bytes:
    """Derive key material bound to a protocol label and the full header.

    salt = SHA-256(header)
    info = label || header
    PRK  = HKDF-Extract(salt, secret)
    OKM  = HKDF-Expand(PRK, info, length)
    """
    salt = hashlib.sha256(header).digest()
    info = label + header
    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt,
        info=info,
    ).derive(secret)


def split_okm(okm: bytes) -> tuple[bytes, bytes]:
    """Split 64 bytes of OKM into a 32-byte data key and 32-byte commitment key."""
    if len(okm) != 64:
        raise ValueError("expected 64 bytes of key material")
    return okm[:32], okm[32:]
