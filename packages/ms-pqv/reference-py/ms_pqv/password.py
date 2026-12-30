"""MS-PQV v1 Password & Vault Key Hierarchy: MQP1 (Section 8).

Implements all three wrapping modes:
- MQP1-Portable (0x0401, 0x0402): Argon2id (OWASP floors) [+ 256-bit ASK]
- MQP1-DeviceLocal (0x0403, 0x0404): OS-backed non-exportable Pepper [+ unlock]
- MQP1-Recovery (0x0405, 0x0406): Independent 256-bit Recovery Kit wrap

Plus checksummed printable codes (MSPQV-AK1, MSPQV-RK1) and VaultRootBundle
deterministic subkey derivation.
"""

from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

from . import aead
from .errors import InvalidFormat, PolicyViolation, decryption_error
from .kdf import ct_eq, derive_header_bound_okm, hkdf_sha512, hmac_sha256, sha256
from .kem import FAMILY_XWING, HybridKEM, SECRET_RAW_LEN
from .padding import MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad
from .signing import HybridSigner
from .suites import (
    DEFAULT_POLICY,
    DOM_ASK_CHECKSUM,
    DOM_MQP1_COMMIT,
    DOM_MQP1_LOCAL_KDF,
    DOM_MQP1_PORTABLE_KDF,
    DOM_MQP1_RECOVERY_KDF,
    DOM_RECOVERY_CHECKSUM,
    DOM_SYM_KID,
    DOM_VAULT_IDENTITY_SIG,
    DOM_VAULT_ITEM_KEY,
    DOM_VAULT_STREAM_KEY,
    DOM_VAULT_USER_KEM,
    MAGIC_MQP1,
    OWASP_MIN_ARGON2_MEMORY_KIB,
    PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB,
    PROTOCOL_VERSION,
    SUITE_MQG1_ED25519_MLDSA65,
    SUITE_MQP1_LOCAL_AES256GCM,
    SUITE_MQP1_LOCAL_XCHACHA20,
    SUITE_MQP1_PORTABLE_AES256GCM,
    SUITE_MQP1_PORTABLE_XCHACHA20,
    SUITE_MQP1_RECOVERY_AES256GCM,
    SUITE_MQP1_RECOVERY_XCHACHA20,
    LocalPolicy,
    reject_if_reserved,
)

PASSWORD_MAGIC = MAGIC_MQP1

FLAG_BUCKET_PADDED = 0x0001
FLAG_HAS_SECRET_KEY = 0x0002
FLAG_HAS_UNLOCK_SECRET = 0x0004

MAX_PASSWORD_LEN = 1024
SALT_LEN = 32
MAX_TIME_COST = 16
MAX_PARALLELISM = 8


@dataclass(frozen=True)
class Argon2Profile:
    memory_kib: int
    time_cost: int
    parallelism: int


PROFILE_MOBILE_STANDARD = Argon2Profile(memory_kib=19_456, time_cost=2, parallelism=1)
PROFILE_MOBILE_HIGH = Argon2Profile(memory_kib=32_768, time_cost=3, parallelism=1)
PROFILE_DESKTOP_STANDARD = Argon2Profile(memory_kib=65_536, time_cost=3, parallelism=1)

DEFAULT_PORTABLE_SUITE = SUITE_MQP1_PORTABLE_AES256GCM
DEFAULT_LOCAL_SUITE = SUITE_MQP1_LOCAL_AES256GCM
DEFAULT_RECOVERY_SUITE = SUITE_MQP1_RECOVERY_AES256GCM

_PORTABLE_AEAD = {
    SUITE_MQP1_PORTABLE_AES256GCM: aead.AEAD_AES256_GCM,
    SUITE_MQP1_PORTABLE_XCHACHA20: aead.AEAD_XCHACHA20_POLY1305,
}
_LOCAL_AEAD = {
    SUITE_MQP1_LOCAL_AES256GCM: aead.AEAD_AES256_GCM,
    SUITE_MQP1_LOCAL_XCHACHA20: aead.AEAD_XCHACHA20_POLY1305,
}
_RECOVERY_AEAD = {
    SUITE_MQP1_RECOVERY_AES256GCM: aead.AEAD_AES256_GCM,
    SUITE_MQP1_RECOVERY_XCHACHA20: aead.AEAD_XCHACHA20_POLY1305,
}

_PORTABLE_HEADER_LEN = 53  # magic(4)+ver(1)+suite(2)+flags(2)+m(4)+t(4)+p(4)+salt(32)
_LOCAL_HEADER_LEN = 57     # magic(4)+ver(1)+suite(2)+flags(2)+device_id(16)+salt(32)
_RECOVERY_HEADER_LEN = 49  # magic(4)+ver(1)+suite(2)+flags(2)+recovery_id(8)+salt(32)


def _validate_password_bytes(password: str | bytes) -> bytes:
    pw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if not (1 <= len(pw) <= MAX_PASSWORD_LEN):
        raise ValueError(f"password length must be in 1..={MAX_PASSWORD_LEN} bytes")
    return pw


def _meets_owasp_floor(memory_kib: int, time_cost: int, parallelism: int) -> bool:
    if memory_kib < OWASP_MIN_ARGON2_MEMORY_KIB or parallelism < 1:
        return False
    return (memory_kib >= 19_456 and time_cost >= 2) or (
        memory_kib >= 47_104 and time_cost >= 1
    )


def validate_argon2_params(
    memory_kib: int,
    time_cost: int,
    parallelism: int,
    *,
    min_memory_kib: int = OWASP_MIN_ARGON2_MEMORY_KIB,
    max_memory_kib: int = PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB,
) -> None:
    """Validate Argon2id parameters strictly BEFORE allocation."""
    if not _meets_owasp_floor(memory_kib, time_cost, parallelism):
        raise ValueError("Argon2id parameters violate OWASP minimum work floor")
    if not (min_memory_kib <= memory_kib <= max_memory_kib):
        raise ValueError("memory_kib outside allowed policy bounds")
    if memory_kib > PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB:
        raise ValueError("memory_kib exceeds protocol absolute cap (1 GiB)")
    if not (1 <= time_cost <= MAX_TIME_COST):
        raise ValueError("time_cost outside allowed range (1..=16)")
    if not (1 <= parallelism <= MAX_PARALLELISM):
        raise ValueError("parallelism outside allowed range (1..=8)")
    if parallelism > memory_kib // 8:
        raise ValueError("parallelism exceeds memory_kib / 8")


def _argon2id_derive(
    pw: bytes,
    salt: bytes,
    memory_kib: int,
    time_cost: int,
    parallelism: int,
) -> bytes:
    return hash_secret_raw(
        secret=pw,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
        version=0x13,
    )


def _mqp1_commit(
    commit_key: bytes,
    header_bytes: bytes,
    aad_hash: bytes,
    ct_and_tag: bytes,
) -> bytes:
    return hmac_sha256(
        commit_key,
        DOM_MQP1_COMMIT
        + header_bytes
        + aad_hash
        + struct.pack(">I", len(ct_and_tag))
        + ct_and_tag,
    )


def _prepare_body(plaintext: bytes, bucket_padding: bool) -> bytes:
    plaintext = bytes(plaintext)
    if bucket_padding:
        if len(plaintext) > MAX_BUCKET_PLAINTEXT:
            raise ValueError("MQP1 padded payload exceeds MAX_BUCKET_PLAINTEXT")
        return bucket_pad(plaintext)
    return plaintext


# ---------------------------------------------------------------------------
# MQP1-Portable (0x0401, 0x0402)
# ---------------------------------------------------------------------------


def _seal_portable_internal(
    password: str | bytes,
    plaintext: bytes,
    *,
    account_secret_key: bytes | None,
    aad: bytes,
    suite_id: int,
    profile: Argon2Profile,
    bucket_padding: bool,
    salt_override: bytes | None = None,
) -> bytes:
    if suite_id not in _PORTABLE_AEAD:
        raise ValueError("unknown MQP1-Portable suite_id")
    pw = _validate_password_bytes(password)
    validate_argon2_params(profile.memory_kib, profile.time_cost, profile.parallelism)
    aad = bytes(aad)

    flags = FLAG_BUCKET_PADDED if bucket_padding else 0
    if account_secret_key is not None:
        ask = bytes(account_secret_key)
        if len(ask) != 32:
            raise ValueError("account_secret_key must be 32 bytes")
        flags |= FLAG_HAS_SECRET_KEY
    else:
        ask = None

    if salt_override is not None:
        if len(salt_override) != SALT_LEN:
            raise ValueError("invalid testkit salt length")
        salt = bytes(salt_override)
    else:
        salt = os.urandom(SALT_LEN)

    header_bytes = (
        PASSWORD_MAGIC
        + struct.pack(
            ">BHHIII",
            PROTOCOL_VERSION,
            suite_id,
            flags,
            profile.memory_kib,
            profile.time_cost,
            profile.parallelism,
        )
        + salt
    )
    assert len(header_bytes) == _PORTABLE_HEADER_LEN

    argon_out = _argon2id_derive(
        pw, salt, profile.memory_kib, profile.time_cost, profile.parallelism
    )
    ikm = argon_out + ask if ask is not None else argon_out

    aead_alg = _PORTABLE_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        ikm, header_bytes, aad_hash, DOM_MQP1_PORTABLE_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    body = _prepare_body(plaintext, bucket_padding)
    ct_and_tag = aead.encrypt(aead_alg, enc_key, nonce, body, header_bytes + aad)
    commitment = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    return header_bytes + struct.pack(">I", len(ct_and_tag)) + ct_and_tag + commitment


def seal_portable(
    password: str | bytes,
    plaintext: bytes,
    *,
    account_secret_key: bytes | None = None,
    aad: bytes = b"",
    suite_id: int = DEFAULT_PORTABLE_SUITE,
    profile: Argon2Profile = PROFILE_DESKTOP_STANDARD,
    bucket_padding: bool = True,
) -> bytes:
    """Wrap plaintext with Argon2id (OWASP floors) + optional 256-bit ASK."""
    return _seal_portable_internal(
        password,
        plaintext,
        account_secret_key=account_secret_key,
        aad=aad,
        suite_id=suite_id,
        profile=profile,
        bucket_padding=bucket_padding,
        salt_override=None,
    )


def open_portable(
    password: str | bytes,
    blob: bytes,
    *,
    account_secret_key: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Verify and unwrap an MQP1-Portable blob under LocalPolicy."""
    blob = bytes(blob)
    aad = bytes(aad)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])

    try:
        pw = _validate_password_bytes(password)
    except ValueError:
        raise decryption_error() from None

    if len(blob) < _PORTABLE_HEADER_LEN + 4 + aead.TAG_LEN + 32 or blob[:4] != PASSWORD_MAGIC:
        raise decryption_error() from None
    version, suite_id, flags, m_kib, t_cost, p_lanes = struct.unpack_from(">BHHIII", blob, 4)
    reject_if_reserved(blob[:4], suite_id)
    if version != PROTOCOL_VERSION or suite_id not in _PORTABLE_AEAD:
        raise decryption_error() from None
    if (flags & ~(FLAG_BUCKET_PADDED | FLAG_HAS_SECRET_KEY)) != 0:
        raise decryption_error() from None

    (ct_len,) = struct.unpack_from(">I", blob, _PORTABLE_HEADER_LEN)
    if ct_len < aead.TAG_LEN or len(blob) != _PORTABLE_HEADER_LEN + 4 + ct_len + 32:
        raise decryption_error() from None

    # LocalPolicy & pre-allocation DoS checks BEFORE running Argon2id!
    if suite_id not in policy.allowed_mqp1_suites:
        raise PolicyViolation(f"MQP1 suite 0x{suite_id:04x} disallowed by LocalPolicy")
    is_padded = bool(flags & FLAG_BUCKET_PADDED)
    has_ask = bool(flags & FLAG_HAS_SECRET_KEY)
    if policy.require_bucket_padding and not is_padded:
        raise PolicyViolation("LocalPolicy requires Bucket Padding on MQP1")
    if policy.require_account_secret_key and not has_ask:
        raise PolicyViolation("LocalPolicy requires Account Secret Key on MQP1-Portable")

    try:
        validate_argon2_params(
            m_kib,
            t_cost,
            p_lanes,
            min_memory_kib=policy.min_argon2_memory_kib,
            max_memory_kib=policy.max_argon2_memory_kib,
        )
    except ValueError:
        raise PolicyViolation("MQP1 Argon2id parameters outside LocalPolicy bounds") from None

    if has_ask:
        if account_secret_key is None or len(account_secret_key) != 32:
            raise decryption_error() from None
        ask_bytes = bytes(account_secret_key)
    else:
        if account_secret_key is not None:
            raise decryption_error() from None
        ask_bytes = None

    salt = blob[21:_PORTABLE_HEADER_LEN]
    header_bytes = blob[:_PORTABLE_HEADER_LEN]
    ct_start = _PORTABLE_HEADER_LEN + 4
    ct_and_tag = blob[ct_start:ct_start + ct_len]
    commitment = blob[ct_start + ct_len:ct_start + ct_len + 32]

    argon_out = _argon2id_derive(pw, salt, m_kib, t_cost, p_lanes)
    ikm = argon_out + ask_bytes if ask_bytes is not None else argon_out

    aead_alg = _PORTABLE_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        ikm, header_bytes, aad_hash, DOM_MQP1_PORTABLE_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    expected_commit = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    if not ct_eq(expected_commit, commitment):
        raise decryption_error() from None

    try:
        body = aead.decrypt(aead_alg, enc_key, nonce, ct_and_tag, header_bytes + aad)
    except aead.AEADFailure:
        raise decryption_error() from None

    return bucket_unpad(body) if is_padded else body


# ---------------------------------------------------------------------------
# MQP1-DeviceLocal (0x0403, 0x0404)
# ---------------------------------------------------------------------------


def _seal_device_local_internal(
    device_pepper: bytes,
    device_id: bytes,
    plaintext: bytes,
    *,
    unlock_secret: bytes | None,
    aad: bytes,
    suite_id: int,
    bucket_padding: bool,
    salt_override: bytes | None = None,
) -> bytes:
    if suite_id not in _LOCAL_AEAD:
        raise ValueError("unknown MQP1-DeviceLocal suite_id")
    device_pepper = bytes(device_pepper)
    device_id = bytes(device_id)
    aad = bytes(aad)
    if len(device_pepper) != 32:
        raise ValueError("device_pepper must be 32 bytes")
    if len(device_id) != 16:
        raise ValueError("device_id must be 16 bytes")

    flags = FLAG_BUCKET_PADDED if bucket_padding else 0
    if unlock_secret is not None:
        us = bytes(unlock_secret)
        if len(us) != 32:
            raise ValueError("unlock_secret must be 32 bytes")
        flags |= FLAG_HAS_UNLOCK_SECRET
        ikm = device_pepper + us
    else:
        ikm = device_pepper

    salt = bytes(salt_override) if salt_override is not None else os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise ValueError("salt must be 32 bytes")

    header_bytes = (
        PASSWORD_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, flags)
        + device_id
        + salt
    )
    assert len(header_bytes) == _LOCAL_HEADER_LEN

    aead_alg = _LOCAL_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        ikm, header_bytes, aad_hash, DOM_MQP1_LOCAL_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    body = _prepare_body(plaintext, bucket_padding)
    ct_and_tag = aead.encrypt(aead_alg, enc_key, nonce, body, header_bytes + aad)
    commitment = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    return header_bytes + struct.pack(">I", len(ct_and_tag)) + ct_and_tag + commitment


def seal_device_local(
    device_pepper: bytes,
    device_id: bytes,
    plaintext: bytes,
    *,
    unlock_secret: bytes | None = None,
    aad: bytes = b"",
    suite_id: int = DEFAULT_LOCAL_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    """Wrap local vault root material under an OS-backed non-exportable Pepper."""
    return _seal_device_local_internal(
        device_pepper,
        device_id,
        plaintext,
        unlock_secret=unlock_secret,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=None,
    )


def open_device_local(
    device_pepper: bytes,
    blob: bytes,
    *,
    expected_device_id: bytes | None = None,
    unlock_secret: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Verify and unwrap an MQP1-DeviceLocal blob."""
    device_pepper = bytes(device_pepper)
    if len(device_pepper) != 32:
        raise ValueError("device_pepper must be 32 bytes")
    blob = bytes(blob)
    aad = bytes(aad)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])
    if len(blob) < _LOCAL_HEADER_LEN + 4 + aead.TAG_LEN + 32 or blob[:4] != PASSWORD_MAGIC:
        raise decryption_error() from None

    version, suite_id, flags = struct.unpack_from(">BHH", blob, 4)
    reject_if_reserved(blob[:4], suite_id)
    if version != PROTOCOL_VERSION or suite_id not in _LOCAL_AEAD:
        raise decryption_error() from None
    if (flags & ~(FLAG_BUCKET_PADDED | FLAG_HAS_UNLOCK_SECRET)) != 0:
        raise decryption_error() from None

    (ct_len,) = struct.unpack_from(">I", blob, _LOCAL_HEADER_LEN)
    if ct_len < aead.TAG_LEN or len(blob) != _LOCAL_HEADER_LEN + 4 + ct_len + 32:
        raise decryption_error() from None

    if suite_id not in policy.allowed_mqp1_suites:
        raise PolicyViolation(f"MQP1-DeviceLocal suite 0x{suite_id:04x} disallowed by LocalPolicy")
    is_padded = bool(flags & FLAG_BUCKET_PADDED)
    if policy.require_bucket_padding and not is_padded:
        raise PolicyViolation("LocalPolicy requires Bucket Padding on MQP1-DeviceLocal")

    device_id = blob[9:25]
    if expected_device_id is not None:
        if len(expected_device_id) != 16 or not ct_eq(device_id, bytes(expected_device_id)):
            raise decryption_error() from None

    has_unlock = bool(flags & FLAG_HAS_UNLOCK_SECRET)
    if has_unlock:
        if unlock_secret is None or len(unlock_secret) != 32:
            raise decryption_error() from None
        ikm = device_pepper + bytes(unlock_secret)
    else:
        if unlock_secret is not None:
            raise decryption_error() from None
        ikm = device_pepper

    header_bytes = blob[:_LOCAL_HEADER_LEN]
    ct_start = _LOCAL_HEADER_LEN + 4
    ct_and_tag = blob[ct_start:ct_start + ct_len]
    commitment = blob[ct_start + ct_len:ct_start + ct_len + 32]

    aead_alg = _LOCAL_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        ikm, header_bytes, aad_hash, DOM_MQP1_LOCAL_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    expected_commit = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    if not ct_eq(expected_commit, commitment):
        raise decryption_error() from None

    try:
        body = aead.decrypt(aead_alg, enc_key, nonce, ct_and_tag, header_bytes + aad)
    except aead.AEADFailure:
        raise decryption_error() from None

    return bucket_unpad(body) if is_padded else body


# ---------------------------------------------------------------------------
# MQP1-Recovery (0x0405, 0x0406)
# ---------------------------------------------------------------------------


def _seal_recovery_internal(
    recovery_secret: bytes,
    recovery_id: bytes,
    plaintext: bytes,
    *,
    aad: bytes,
    suite_id: int,
    bucket_padding: bool,
    salt_override: bytes | None = None,
) -> bytes:
    if suite_id not in _RECOVERY_AEAD:
        raise ValueError("unknown MQP1-Recovery suite_id")
    recovery_secret = bytes(recovery_secret)
    recovery_id = bytes(recovery_id)
    aad = bytes(aad)
    if len(recovery_secret) != 32:
        raise ValueError("recovery_secret must be 32 bytes")
    if len(recovery_id) != 8:
        raise ValueError("recovery_id must be 8 bytes")

    flags = FLAG_BUCKET_PADDED if bucket_padding else 0
    salt = bytes(salt_override) if salt_override is not None else os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise ValueError("salt must be 32 bytes")

    header_bytes = (
        PASSWORD_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, flags)
        + recovery_id
        + salt
    )
    assert len(header_bytes) == _RECOVERY_HEADER_LEN

    aead_alg = _RECOVERY_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        recovery_secret, header_bytes, aad_hash, DOM_MQP1_RECOVERY_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    body = _prepare_body(plaintext, bucket_padding)
    ct_and_tag = aead.encrypt(aead_alg, enc_key, nonce, body, header_bytes + aad)
    commitment = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    return header_bytes + struct.pack(">I", len(ct_and_tag)) + ct_and_tag + commitment


def seal_recovery(
    recovery_secret: bytes,
    recovery_id: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    suite_id: int = DEFAULT_RECOVERY_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    """Wrap plaintext for an offline Recovery Kit (independent of password & OS Pepper)."""
    return _seal_recovery_internal(
        recovery_secret,
        recovery_id,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=None,
    )


def open_recovery(
    recovery_secret: bytes,
    blob: bytes,
    *,
    expected_recovery_id: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Verify and unwrap an MQP1-Recovery blob."""
    recovery_secret = bytes(recovery_secret)
    if len(recovery_secret) != 32:
        raise ValueError("recovery_secret must be 32 bytes")
    blob = bytes(blob)
    aad = bytes(aad)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])
    if len(blob) < _RECOVERY_HEADER_LEN + 4 + aead.TAG_LEN + 32 or blob[:4] != PASSWORD_MAGIC:
        raise decryption_error() from None

    version, suite_id, flags = struct.unpack_from(">BHH", blob, 4)
    reject_if_reserved(blob[:4], suite_id)
    if version != PROTOCOL_VERSION or suite_id not in _RECOVERY_AEAD:
        raise decryption_error() from None
    if (flags & ~FLAG_BUCKET_PADDED) != 0:
        raise decryption_error() from None

    (ct_len,) = struct.unpack_from(">I", blob, _RECOVERY_HEADER_LEN)
    if ct_len < aead.TAG_LEN or len(blob) != _RECOVERY_HEADER_LEN + 4 + ct_len + 32:
        raise decryption_error() from None

    if suite_id not in policy.allowed_mqp1_suites:
        raise PolicyViolation(f"MQP1-Recovery suite 0x{suite_id:04x} disallowed by LocalPolicy")
    is_padded = bool(flags & FLAG_BUCKET_PADDED)
    if policy.require_bucket_padding and not is_padded:
        raise PolicyViolation("LocalPolicy requires Bucket Padding on MQP1-Recovery")

    recovery_id = blob[9:17]
    if expected_recovery_id is not None:
        if len(expected_recovery_id) != 8 or not ct_eq(recovery_id, bytes(expected_recovery_id)):
            raise decryption_error() from None

    header_bytes = blob[:_RECOVERY_HEADER_LEN]
    ct_start = _RECOVERY_HEADER_LEN + 4
    ct_and_tag = blob[ct_start:ct_start + ct_len]
    commitment = blob[ct_start + ct_len:ct_start + ct_len + 32]

    aead_alg = _RECOVERY_AEAD[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        recovery_secret, header_bytes, aad_hash, DOM_MQP1_RECOVERY_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    expected_commit = _mqp1_commit(commit_key, header_bytes, aad_hash, ct_and_tag)
    if not ct_eq(expected_commit, commitment):
        raise decryption_error() from None

    try:
        body = aead.decrypt(aead_alg, enc_key, nonce, ct_and_tag, header_bytes + aad)
    except aead.AEADFailure:
        raise decryption_error() from None

    return bucket_unpad(body) if is_padded else body


# ---------------------------------------------------------------------------
# Printable Checksummed Secret Encodings (Section 8.6)
# ---------------------------------------------------------------------------


def _encode_checksummed_b32(prefix: str, domain: bytes, secret: bytes) -> str:
    secret = bytes(secret)
    if len(secret) != 32:
        raise ValueError("secret must be 32 bytes")
    checksum = sha256(domain + secret)[:4]
    b32 = base64.b32encode(secret + checksum).decode("ascii").rstrip("=")
    groups = [b32[i:i + 4] for i in range(0, len(b32), 4)]
    return f"{prefix}-" + "-".join(groups)


def _decode_checksummed_b32(prefix: str, domain: bytes, code: str) -> bytes:
    normalized = "".join(code.strip().split()).replace("-", "").upper()
    expected_prefix = prefix.replace("-", "").upper()
    if not normalized.startswith(expected_prefix):
        raise InvalidFormat(f"invalid {prefix} code prefix")
    body = normalized[len(expected_prefix):]
    if len(body) != 58:  # ceil(36 * 8 / 5) == 58
        raise InvalidFormat(f"invalid {prefix} code length")
    padded = body + "=" * ((8 - (len(body) % 8)) % 8)
    try:
        raw = base64.b32decode(padded, casefold=False)
    except Exception as exc:
        raise InvalidFormat(f"invalid Base32 in {prefix} code") from exc
    if len(raw) != 36 or base64.b32encode(raw).decode("ascii").rstrip("=") != body:
        raise InvalidFormat(f"non-canonical Base32 in {prefix} code")
    secret, checksum = raw[:32], raw[32:]
    expected = sha256(domain + secret)[:4]
    if not ct_eq(checksum, expected):
        raise InvalidFormat(f"{prefix} checksum mismatch")
    return secret


def encode_account_secret_key(ask: bytes) -> str:
    return _encode_checksummed_b32("MSPQV-AK1", DOM_ASK_CHECKSUM, ask)


def decode_account_secret_key(code: str) -> bytes:
    return _decode_checksummed_b32("MSPQV-AK1", DOM_ASK_CHECKSUM, code)


def encode_recovery_secret(recovery_secret: bytes) -> str:
    return _encode_checksummed_b32("MSPQV-RK1", DOM_RECOVERY_CHECKSUM, recovery_secret)


def decode_recovery_secret(code: str) -> bytes:
    return _decode_checksummed_b32("MSPQV-RK1", DOM_RECOVERY_CHECKSUM, code)


# ---------------------------------------------------------------------------
# VaultRootBundle & Deterministic Subkey Hierarchy (Section 8.7)
# ---------------------------------------------------------------------------

VAULT_BUNDLE_VERSION = 0x01
VAULT_BUNDLE_LEN = 53


@dataclass(frozen=True)
class VaultRootBundle:
    vault_id: bytes        # 16 B public UUID
    key_version: int       # u32 >= 1
    vault_root_key: bytes  # 32 B CSPRNG root key

    def encode(self) -> bytes:
        if len(self.vault_id) != 16:
            raise ValueError("vault_id must be 16 bytes")
        if not (1 <= self.key_version < (1 << 32)):
            raise ValueError("key_version must be u32 >= 1")
        if len(self.vault_root_key) != 32:
            raise ValueError("vault_root_key must be 32 bytes")
        return (
            bytes((VAULT_BUNDLE_VERSION,))
            + self.vault_id
            + struct.pack(">I", self.key_version)
            + self.vault_root_key
        )

    @classmethod
    def decode(cls, raw: bytes) -> "VaultRootBundle":
        raw = bytes(raw)
        if len(raw) != VAULT_BUNDLE_LEN or raw[0] != VAULT_BUNDLE_VERSION:
            raise InvalidFormat("invalid VaultRootBundle encoding")
        vault_id = raw[1:17]
        (key_version,) = struct.unpack_from(">I", raw, 17)
        if key_version == 0:
            raise InvalidFormat("key_version must be >= 1")
        return cls(vault_id=vault_id, key_version=key_version, vault_root_key=raw[21:53])


@dataclass(frozen=True)
class DerivedVaultKeys:
    vault_item_key: bytes          # 32 B for MQN1-Sym
    vault_item_key_id: bytes       # 8 B non-secret key_id
    vault_stream_key: bytes        # 32 B for MQC1-Sym (> 65,532 B attachments)
    vault_identity_signer: HybridSigner  # MQS1 / MQV1 for VaultStateHead & Legacy Manifest
    user_kem: HybridKEM            # MQD1 / MQK1 for receiving Legacy / shared wraps


def derive_vault_keys(
    bundle: VaultRootBundle,
    *,
    sig_suite_id: int = SUITE_MQG1_ED25519_MLDSA65,
    kem_family: int = FAMILY_XWING,
) -> DerivedVaultKeys:
    """Deterministically derive all operational vault subkeys via HKDF-SHA-512."""
    kv = struct.pack(">I", bundle.key_version)
    vrk = bundle.vault_root_key
    vid = bundle.vault_id

    item_key = hkdf_sha512(vrk, salt=vid, info=DOM_VAULT_ITEM_KEY + kv, length=32)
    item_key_id = sha256(DOM_SYM_KID + vid + kv)[:8]
    stream_key = hkdf_sha512(vrk, salt=vid, info=DOM_VAULT_STREAM_KEY + kv, length=32)

    id_seeds = hkdf_sha512(
        vrk,
        salt=vid,
        info=DOM_VAULT_IDENTITY_SIG + struct.pack(">H", sig_suite_id) + kv,
        length=64,
    )
    identity_signer = HybridSigner(sig_suite_id, id_seeds[:32], id_seeds[32:64])

    kem_secret_len = SECRET_RAW_LEN[kem_family]
    kem_secret = hkdf_sha512(
        vrk,
        salt=vid,
        info=DOM_VAULT_USER_KEM + bytes((kem_family,)) + kv,
        length=kem_secret_len,
    )
    user_kem = HybridKEM(kem_family, kem_secret)

    return DerivedVaultKeys(
        vault_item_key=item_key,
        vault_item_key_id=item_key_id,
        vault_stream_key=stream_key,
        vault_identity_signer=identity_signer,
        user_kem=user_kem,
    )
