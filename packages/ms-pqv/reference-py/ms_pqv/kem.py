"""Hybrid KEM key management for the two MS-PQV v1 KEM families.

Family 1 (``FAMILY_XWING``): X-Wing = X25519 + ML-KEM-768, draft-11.
Family 2 (``FAMILY_COMPOSITE_MAX``): X25519 + ML-KEM-1024 combined with the
NIST SP 800-227 (Section 4.6.2) IND-CCA-preserving combiner over SHA3-256:
    ss = SHA3-256(domain || ss_X || ss_M || ct_X || ct_M || pk_X || pk_M)
All component lengths are fixed by the family, so the encoding is unambiguous.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from . import xwing
from .errors import InvalidFormat

KEM_PUBLIC_MAGIC = b"MQK1"
KEM_PRIVATE_MAGIC = b"MQD1"

FAMILY_XWING = 1
FAMILY_COMPOSITE_MAX = 2

X25519_LEN = 32
MLKEM1024_PUBLIC_LEN = 1568
MLKEM1024_CIPHERTEXT_LEN = 1568
MLKEM1024_SEED_LEN = 64

XWING_PUBLIC_LEN = xwing.XWING_PUBLIC_KEY_LEN        # 1216
XWING_CIPHERTEXT_LEN = xwing.XWING_CIPHERTEXT_LEN    # 1120
XWING_SEED_LEN = xwing.XWING_SEED_LEN                # 32

COMPOSITE_PUBLIC_LEN = X25519_LEN + MLKEM1024_PUBLIC_LEN    # 1600
COMPOSITE_CIPHERTEXT_LEN = X25519_LEN + MLKEM1024_CIPHERTEXT_LEN  # 1600
COMPOSITE_SECRET_LEN = X25519_LEN + MLKEM1024_SEED_LEN      # 96

PUBLIC_RAW_LEN = {
    FAMILY_XWING: XWING_PUBLIC_LEN,
    FAMILY_COMPOSITE_MAX: COMPOSITE_PUBLIC_LEN,
}
SECRET_RAW_LEN = {
    FAMILY_XWING: XWING_SEED_LEN,
    FAMILY_COMPOSITE_MAX: COMPOSITE_SECRET_LEN,
}
CIPHERTEXT_LEN = {
    FAMILY_XWING: XWING_CIPHERTEXT_LEN,
    FAMILY_COMPOSITE_MAX: COMPOSITE_CIPHERTEXT_LEN,
}

COMPOSITE_DOMAIN = b"MS-PQV-v1|composite-kem|x25519+ml-kem-1024|sha3-256\x00"


def _composite_combine(
    ss_x: bytes,
    ss_m: bytes,
    ct_x: bytes,
    ct_m: bytes,
    pk_x: bytes,
    pk_m: bytes,
) -> bytes:
    return hashlib.sha3_256(
        COMPOSITE_DOMAIN + ss_x + ss_m + ct_x + ct_m + pk_x + pk_m
    ).digest()


def parse_public_blob(blob: bytes) -> tuple[int, bytes]:
    """Validate a KEM public-key blob.  Returns (family, raw_public_key)."""
    blob = bytes(blob)
    if len(blob) < 5 or blob[:4] != KEM_PUBLIC_MAGIC:
        raise InvalidFormat("invalid KEM public key magic")
    family = blob[4]
    raw = blob[5:]
    if family not in PUBLIC_RAW_LEN or len(raw) != PUBLIC_RAW_LEN[family]:
        raise InvalidFormat("invalid KEM public key length or family")
    return family, raw


def parse_secret_blob(blob: bytes) -> tuple[int, bytes]:
    """Validate a KEM secret-key blob.  Returns (family, raw_secret)."""
    blob = bytes(blob)
    if len(blob) < 5 or blob[:4] != KEM_PRIVATE_MAGIC:
        raise InvalidFormat("invalid KEM secret key magic")
    family = blob[4]
    raw = blob[5:]
    if family not in SECRET_RAW_LEN or len(raw) != SECRET_RAW_LEN[family]:
        raise InvalidFormat("invalid KEM secret key length or family")
    return family, raw


def encapsulate_to(public_blob: bytes) -> tuple[int, bytes, bytes]:
    """Encapsulate to a serialized public key.  Returns (family, ss, ct).

    The raw ciphertext format is family-specific: X-Wing is ``ct_M || ct_X``
    (per draft-11); Composite-Max is ``ct_X || ct_M``.  Wire formats that
    expose separate ``ct_X`` and ``ct_M`` fields must use
    :func:`split_ciphertext` / :func:`join_ciphertext`.
    """
    family, raw = parse_public_blob(public_blob)
    if family == FAMILY_XWING:
        ss, ct = xwing.encapsulate(raw)
        return family, ss, ct

    pk_x = raw[:X25519_LEN]
    pk_m = raw[X25519_LEN:]
    ss_m, ct_m = mlkem.MLKEM1024PublicKey.from_public_bytes(pk_m).encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    ct_x = eph.public_key().public_bytes_raw()
    ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    ss = _composite_combine(ss_x, ss_m, ct_x, ct_m, pk_x, pk_m)
    return family, ss, ct_x + ct_m


def split_ciphertext(family: int, ct: bytes) -> tuple[bytes, bytes]:
    """Normalize a raw KEM ciphertext to ``(ct_X, ct_M)`` for wire formats."""
    ct = bytes(ct)
    if family == FAMILY_XWING:
        if len(ct) != XWING_CIPHERTEXT_LEN:
            raise ValueError("invalid X-Wing ciphertext length")
        # X-Wing: ct = ct_M (1088) || ct_X (32)
        return ct[-X25519_LEN:], ct[:-X25519_LEN]
    if family == FAMILY_COMPOSITE_MAX:
        if len(ct) != COMPOSITE_CIPHERTEXT_LEN:
            raise ValueError("invalid Composite-Max ciphertext length")
        # Composite-Max: ct = ct_X (32) || ct_M (1568)
        return ct[:X25519_LEN], ct[X25519_LEN:]
    raise ValueError("unknown KEM family")


def join_ciphertext(family: int, ct_x: bytes, ct_m: bytes) -> bytes:
    """Rebuild the raw KEM ciphertext from the wire fields ``(ct_X, ct_M)``."""
    ct_x = bytes(ct_x)
    ct_m = bytes(ct_m)
    if len(ct_x) != X25519_LEN:
        raise ValueError("invalid ct_X length")
    if family == FAMILY_XWING:
        if len(ct_m) != XWING_CIPHERTEXT_LEN - X25519_LEN:
            raise ValueError("invalid ct_M length")
        return ct_m + ct_x
    if family == FAMILY_COMPOSITE_MAX:
        if len(ct_m) != COMPOSITE_CIPHERTEXT_LEN - X25519_LEN:
            raise ValueError("invalid ct_M length")
        return ct_x + ct_m
    raise ValueError("unknown KEM family")


class HybridKEM:
    """A hybrid KEM key pair (X-Wing or Composite-Max)."""

    __slots__ = ("family", "_raw", "_pk_raw", "_xwing_seed", "_sk_x", "_sk_m")

    def __init__(self, family: int, secret_raw: bytes):
        if family not in SECRET_RAW_LEN:
            raise ValueError("unknown KEM family")
        secret_raw = bytes(secret_raw)
        if len(secret_raw) != SECRET_RAW_LEN[family]:
            raise ValueError("invalid secret key length")
        self.family = family
        self._raw = secret_raw
        self._xwing_seed: bytes | None = None
        self._sk_x = None
        self._sk_m = None

        if family == FAMILY_XWING:
            self._xwing_seed = secret_raw
            self._sk_m, self._sk_x = xwing.expand_seed(secret_raw)
            self._pk_raw = xwing.public_from_seed(secret_raw)
        else:
            sk_x = x25519.X25519PrivateKey.from_private_bytes(secret_raw[:X25519_LEN])
            sk_m = mlkem.MLKEM1024PrivateKey.from_seed_bytes(secret_raw[X25519_LEN:])
            self._sk_x = sk_x
            self._sk_m = sk_m
            self._pk_raw = (
                sk_x.public_key().public_bytes_raw()
                + sk_m.public_key().public_bytes_raw()
            )

    # -- construction -----------------------------------------------------

    @classmethod
    def generate(cls, family: int = FAMILY_XWING) -> "HybridKEM":
        if family == FAMILY_XWING:
            return cls(FAMILY_XWING, os.urandom(XWING_SEED_LEN))
        if family == FAMILY_COMPOSITE_MAX:
            sk_x = x25519.X25519PrivateKey.generate()
            sk_m = mlkem.MLKEM1024PrivateKey.generate()
            return cls(
                FAMILY_COMPOSITE_MAX,
                sk_x.private_bytes_raw() + sk_m.private_bytes_raw(),
            )
        raise ValueError("unknown KEM family")

    @classmethod
    def from_secret_blob(cls, blob: bytes) -> "HybridKEM":
        family, raw = parse_secret_blob(blob)
        return cls(family, raw)

    # -- serialization ----------------------------------------------------

    def public_raw(self) -> bytes:
        return self._pk_raw

    def public_blob(self) -> bytes:
        return KEM_PUBLIC_MAGIC + bytes([self.family]) + self._pk_raw

    def secret_blob(self) -> bytes:
        return KEM_PRIVATE_MAGIC + bytes([self.family]) + self._raw

    def recipient_id(self) -> bytes:
        """8-byte key identifier derived from the public-key blob."""
        return hashlib.sha256(self.public_blob()).digest()[:8]

    # -- KEM operations ---------------------------------------------------

    def encapsulate(self) -> tuple[bytes, bytes]:
        """Returns (shared_secret, ciphertext) for this key pair's public key."""
        _, ss, ct = encapsulate_to(self.public_blob())
        return ss, ct

    def decapsulate(self, ciphertext: bytes) -> bytes:
        """Returns the shared secret for ciphertext.  Raises ValueError on bad input."""
        ciphertext = bytes(ciphertext)
        if len(ciphertext) != CIPHERTEXT_LEN[self.family]:
            raise ValueError("invalid KEM ciphertext length")

        if self.family == FAMILY_XWING:
            return xwing.decapsulate(self._xwing_seed, ciphertext)

        ct_x = ciphertext[:X25519_LEN]
        ct_m = ciphertext[X25519_LEN:]
        ss_x = self._sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        ss_m = self._sk_m.decapsulate(ct_m)
        pk_x = self._pk_raw[:X25519_LEN]
        pk_m = self._pk_raw[X25519_LEN:]
        return _composite_combine(ss_x, ss_m, ct_x, ct_m, pk_x, pk_m)
