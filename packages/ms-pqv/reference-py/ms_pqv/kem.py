"""Hybrid KEM key management for MS-PQV v1 (MQK1 / MQD1, Section 3).

Family 0x01 (FAMILY_XWING):
    X-Wing = ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem-11)

Family 0x02 (FAMILY_COMPOSITE_MAX):
    Protocol composition (NOT a standalone published standard):
    X25519 + ML-KEM-1024 with NIST SP 800-227 Section 4.6.2 combiner:
        SHA3-256(DOM_COMPOSITE_KEM || ss_X || ss_M || ct_X || ct_M || pk_X || pk_M)
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from . import xwing
from .errors import InvalidFormat
from .kdf import ct_eq, sha256
from .suites import (
    DOM_COMPOSITE_KEM,
    DOM_RID,
    MAGIC_MQD1,
    MAGIC_MQK1,
    PROTOCOL_VERSION,
)

KEM_PUBLIC_MAGIC = MAGIC_MQK1
KEM_PRIVATE_MAGIC = MAGIC_MQD1

FAMILY_XWING = 0x01
FAMILY_COMPOSITE_MAX = 0x02

X25519_LEN = 32
MLKEM1024_PUBLIC_LEN = 1568
MLKEM1024_CIPHERTEXT_LEN = 1568
MLKEM1024_SEED_LEN = 64

XWING_PUBLIC_LEN = xwing.XWING_PUBLIC_KEY_LEN          # 1216
XWING_CIPHERTEXT_LEN = xwing.XWING_CIPHERTEXT_LEN      # 1120
XWING_SEED_LEN = xwing.XWING_SEED_LEN                  # 32

COMPOSITE_PUBLIC_LEN = X25519_LEN + MLKEM1024_PUBLIC_LEN            # 1600
COMPOSITE_CIPHERTEXT_LEN = X25519_LEN + MLKEM1024_CIPHERTEXT_LEN    # 1600
COMPOSITE_SECRET_LEN = X25519_LEN + MLKEM1024_SEED_LEN              # 96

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

_ZERO_32 = b"\x00" * 32


def _composite_combine(
    ss_x: bytes,
    ss_m: bytes,
    ct_x: bytes,
    ct_m: bytes,
    pk_x: bytes,
    pk_m: bytes,
) -> bytes:
    return hashlib.sha3_256(
        DOM_COMPOSITE_KEM + ss_x + ss_m + ct_x + ct_m + pk_x + pk_m
    ).digest()


def recipient_id_from_public_blob(public_blob: bytes) -> bytes:
    """Canonical 8-byte domain-separated recipient ID for an MQK1 blob."""
    parse_public_blob(public_blob)
    return sha256(DOM_RID + bytes(public_blob))[:8]


def parse_public_blob(blob: bytes) -> tuple[int, bytes]:
    """Strictly validate an MQK1 public-key blob. Returns (family, raw_pk)."""
    blob = bytes(blob)
    if len(blob) < 6 or blob[:4] != KEM_PUBLIC_MAGIC:
        raise InvalidFormat("invalid MQK1 public key magic")
    if blob[4] != PROTOCOL_VERSION:
        raise InvalidFormat("unsupported MQK1 version")
    family = blob[5]
    raw = blob[6:]
    if family not in PUBLIC_RAW_LEN or len(raw) != PUBLIC_RAW_LEN[family]:
        raise InvalidFormat("invalid MQK1 public key length or family")
    return family, raw


def parse_secret_blob(blob: bytes) -> tuple[int, bytes]:
    """Strictly validate an MQD1 secret-key blob. Returns (family, raw_secret)."""
    blob = bytes(blob)
    if len(blob) < 6 or blob[:4] != KEM_PRIVATE_MAGIC:
        raise InvalidFormat("invalid MQD1 secret key magic")
    if blob[4] != PROTOCOL_VERSION:
        raise InvalidFormat("unsupported MQD1 version")
    family = blob[5]
    raw = blob[6:]
    if family not in SECRET_RAW_LEN or len(raw) != SECRET_RAW_LEN[family]:
        raise InvalidFormat("invalid MQD1 secret key length or family")
    return family, raw


def encapsulate_to(public_blob: bytes) -> tuple[int, bytes, bytes]:
    """Encapsulate to an MQK1 public-key blob. Returns (family, ss[32], ct_raw)."""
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
    if ct_eq(ss_x, _ZERO_32):
        raise ValueError("low-order X25519 peer public key rejected")
    ss = _composite_combine(ss_x, ss_m, ct_x, ct_m, pk_x, pk_m)
    return family, ss, ct_x + ct_m


def split_ciphertext(family: int, ct: bytes) -> tuple[bytes, bytes]:
    """Normalize raw KEM ciphertext to wire order (ct_X[32], ct_M)."""
    ct = bytes(ct)
    if family == FAMILY_XWING:
        if len(ct) != XWING_CIPHERTEXT_LEN:
            raise ValueError("invalid X-Wing ciphertext length")
        return ct[-X25519_LEN:], ct[:-X25519_LEN]
    if family == FAMILY_COMPOSITE_MAX:
        if len(ct) != COMPOSITE_CIPHERTEXT_LEN:
            raise ValueError("invalid Composite-Max ciphertext length")
        return ct[:X25519_LEN], ct[X25519_LEN:]
    raise ValueError("unknown KEM family")


def join_ciphertext(family: int, ct_x: bytes, ct_m: bytes) -> bytes:
    """Rebuild raw KEM ciphertext from wire order (ct_X[32], ct_M)."""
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
    """A hybrid KEM key pair (X-Wing or Composite-Max) serialized as MQK1/MQD1."""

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

    def public_raw(self) -> bytes:
        return self._pk_raw

    def public_blob(self) -> bytes:
        return KEM_PUBLIC_MAGIC + bytes((PROTOCOL_VERSION, self.family)) + self._pk_raw

    def secret_blob(self) -> bytes:
        return KEM_PRIVATE_MAGIC + bytes((PROTOCOL_VERSION, self.family)) + self._raw

    def recipient_id(self) -> bytes:
        return sha256(DOM_RID + self.public_blob())[:8]

    def encapsulate(self) -> tuple[bytes, bytes]:
        _, ss, ct = encapsulate_to(self.public_blob())
        return ss, ct

    def decapsulate(self, ciphertext: bytes) -> bytes:
        ciphertext = bytes(ciphertext)
        if len(ciphertext) != CIPHERTEXT_LEN[self.family]:
            raise ValueError("invalid KEM ciphertext length")
        if self.family == FAMILY_XWING:
            assert self._xwing_seed is not None
            return xwing.decapsulate(self._xwing_seed, ciphertext)

        ct_x = ciphertext[:X25519_LEN]
        ct_m = ciphertext[X25519_LEN:]
        ss_x = self._sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        if ct_eq(ss_x, _ZERO_32):
            raise ValueError("low-order X25519 ciphertext rejected")
        ss_m = self._sk_m.decapsulate(ct_m)
        pk_x = self._pk_raw[:X25519_LEN]
        pk_m = self._pk_raw[X25519_LEN:]
        return _composite_combine(ss_x, ss_m, ct_x, ct_m, pk_x, pk_m)
