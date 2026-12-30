"""Password-based authenticated encryption (wire format MQP1).

Argon2id (RFC 9106) -> HKDF-SHA-512 (enc_key || commit_key) ->
XChaCha20-Poly1305 with a 192-bit random nonce and a key-commitment tag.

Defaults (m = 64 MiB, t = 3, p = 1) are above the OWASP 2026 minimum profiles
and follow the RFC 9106 second recommended profile; tune them on production
hardware so one derivation stays below ~1 second.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from argon2.low_level import Type, hash_secret_raw

from . import aead
from .errors import DecryptionError, decryption_error
from .kdf import derive_material, split_okm

PASSWORD_MAGIC = b"MQP1"
KEY_SCHEDULE_LABEL = b"MS-PQV-v1|password|key-schedule|"

DEFAULT_MEMORY_KIB = 64 * 1024  # 64 MiB
DEFAULT_TIME_COST = 3
DEFAULT_PARALLELISM = 1

SALT_LEN = 16
MIN_MEMORY_KIB = 8 * 1024
MAX_MEMORY_KIB = 1024 * 1024  # 1 GiB anti-DoS cap for untrusted input
MAX_TIME_COST = 16
MAX_PARALLELISM = 8

_NONCE_LEN = aead.NONCE_LEN[aead.AEAD_XCHACHA20_POLY1305]
_HEADER_LEN = 4 + 1 + 4 + 4 + 4 + SALT_LEN + _NONCE_LEN


def _validate_params(memory_kib: int, time_cost: int, parallelism: int) -> None:
    if not (MIN_MEMORY_KIB <= memory_kib <= MAX_MEMORY_KIB):
        raise ValueError("memory_kib outside supported range")
    if not (1 <= time_cost <= MAX_TIME_COST):
        raise ValueError("time_cost outside supported range")
    if not (1 <= parallelism <= MAX_PARALLELISM):
        raise ValueError("parallelism outside supported range")


def _encode_header(memory_kib: int, time_cost: int, parallelism: int, salt: bytes, nonce: bytes) -> bytes:
    return (
        PASSWORD_MAGIC
        + bytes((aead.AEAD_XCHACHA20_POLY1305,))
        + struct.pack(">III", memory_kib, time_cost, parallelism)
        + salt
        + nonce
    )


def _derive(password: bytes, salt: bytes, memory_kib: int, time_cost: int, parallelism: int) -> bytes:
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
        version=19,
    )


def seal_with_password(
    password: str | bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    memory_kib: int = DEFAULT_MEMORY_KIB,
    time_cost: int = DEFAULT_TIME_COST,
    parallelism: int = DEFAULT_PARALLELISM,
) -> bytes:
    """Encrypt ``plaintext`` under a password."""
    pw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if not pw:
        raise ValueError("password must not be empty")
    _validate_params(memory_kib, time_cost, parallelism)
    plaintext = bytes(plaintext)
    aad = bytes(aad)

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    header = _encode_header(memory_kib, time_cost, parallelism, salt, nonce)

    raw = _derive(pw, salt, memory_kib, time_cost, parallelism)
    okm = derive_material(raw, header, KEY_SCHEDULE_LABEL, 64)
    enc_key, commit_key = split_okm(okm)

    ct = aead.encrypt(aead.AEAD_XCHACHA20_POLY1305, enc_key, nonce, plaintext, header + aad)
    commitment = hmac.new(commit_key, header + ct, hashlib.sha256).digest()
    return header + struct.pack(">I", len(ct)) + ct + commitment


def open_with_password(
    password: str | bytes,
    blob: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """Decrypt a password-protected blob.  Raises DecryptionError on any failure."""
    pw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    blob = bytes(blob)
    aad = bytes(aad)

    if len(blob) < _HEADER_LEN + 4 + 16 + 32 or blob[:4] != PASSWORD_MAGIC:
        raise decryption_error() from None
    if blob[4] != aead.AEAD_XCHACHA20_POLY1305:
        raise decryption_error() from None

    memory_kib, time_cost, parallelism = struct.unpack_from(">III", blob, 5)
    if not (
        MIN_MEMORY_KIB <= memory_kib <= MAX_MEMORY_KIB
        and 1 <= time_cost <= MAX_TIME_COST
        and 1 <= parallelism <= MAX_PARALLELISM
    ):
        raise decryption_error() from None

    salt = blob[17:17 + SALT_LEN]
    nonce = blob[17 + SALT_LEN:_HEADER_LEN]
    header = blob[:_HEADER_LEN]

    (ct_len,) = struct.unpack_from(">I", blob, _HEADER_LEN)
    if ct_len < 16 or len(blob) != _HEADER_LEN + 4 + ct_len + 32:
        raise decryption_error() from None
    ct_start = _HEADER_LEN + 4
    ct = blob[ct_start:ct_start + ct_len]
    commitment = blob[ct_start + ct_len:ct_start + ct_len + 32]

    raw = _derive(pw, salt, memory_kib, time_cost, parallelism)
    okm = derive_material(raw, header, KEY_SCHEDULE_LABEL, 64)
    enc_key, commit_key = split_okm(okm)

    expected = hmac.new(commit_key, header + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, commitment):
        raise decryption_error() from None

    try:
        return aead.decrypt(aead.AEAD_XCHACHA20_POLY1305, enc_key, nonce, ct, header + aad)
    except aead.AEADFailure:
        raise decryption_error() from None
