"""NON-PRODUCTION deterministic testkit for MS-PQV v1 conformance vector generation.

WARNING: Caller-controlled randomness is STRICTLY FORBIDDEN in production.
This module is never re-exported from `ms_pqv` and refuses to execute unless
`MS_PQV_ALLOW_TESTKIT=1` is explicitly set in the environment.
"""

from __future__ import annotations

import os
from typing import BinaryIO

from . import envelope, password, shamir, streaming


def _require_testkit_gate() -> None:
    if os.environ.get("MS_PQV_ALLOW_TESTKIT") != "1":
        raise RuntimeError(
            "ms_pqv.testkit is disabled outside test/vector generation; "
            "set MS_PQV_ALLOW_TESTKIT=1 only in non-production test harnesses"
        )


def deterministic_seal_sym(
    sym_key: bytes,
    key_id: bytes,
    plaintext: bytes,
    *,
    salt: bytes,
    aad: bytes = b"",
    suite_id: int = envelope.DEFAULT_SYM_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    _require_testkit_gate()
    return envelope._seal_sym_internal(
        sym_key,
        key_id,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=salt,
    )


def deterministic_seal_kem_fixed_nonce(
    recipient_public: bytes,
    plaintext: bytes,
    *,
    nonce: bytes,
    aad: bytes = b"",
    suite_id: int = envelope.DEFAULT_KEM_SUITE,
    bucket_padding: bool = False,
) -> bytes:
    """Seal MQN1-KEM with fixed AEAD nonce (KEM encaps remains fresh CSPRNG in OpenSSL)."""
    _require_testkit_gate()
    return envelope._seal_kem_internal(
        recipient_public,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        nonce_override=nonce,
    )


def deterministic_seal_portable(
    pw: str | bytes,
    plaintext: bytes,
    *,
    salt: bytes,
    account_secret_key: bytes | None = None,
    aad: bytes = b"",
    suite_id: int = password.DEFAULT_PORTABLE_SUITE,
    profile: password.Argon2Profile = password.PROFILE_MOBILE_STANDARD,
    bucket_padding: bool = True,
) -> bytes:
    _require_testkit_gate()
    return password._seal_portable_internal(
        pw,
        plaintext,
        account_secret_key=account_secret_key,
        aad=aad,
        suite_id=suite_id,
        profile=profile,
        bucket_padding=bucket_padding,
        salt_override=salt,
    )


def deterministic_seal_device_local(
    device_pepper: bytes,
    device_id: bytes,
    plaintext: bytes,
    *,
    salt: bytes,
    unlock_secret: bytes | None = None,
    aad: bytes = b"",
    suite_id: int = password.DEFAULT_LOCAL_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    _require_testkit_gate()
    return password._seal_device_local_internal(
        device_pepper,
        device_id,
        plaintext,
        unlock_secret=unlock_secret,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=salt,
    )


def deterministic_seal_recovery(
    recovery_secret: bytes,
    recovery_id: bytes,
    plaintext: bytes,
    *,
    salt: bytes,
    aad: bytes = b"",
    suite_id: int = password.DEFAULT_RECOVERY_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    _require_testkit_gate()
    return password._seal_recovery_internal(
        recovery_secret,
        recovery_id,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=salt,
    )


def deterministic_seal_stream_sym(
    sym_key: bytes,
    key_id: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    stream_id: bytes,
    salt: bytes,
    aad: bytes = b"",
    suite_id: int = streaming.DEFAULT_STREAM_SYM_SUITE,
    chunk_size: int = streaming.DEFAULT_CHUNK_SIZE,
) -> int:
    _require_testkit_gate()
    return streaming._seal_stream_sym_internal(
        sym_key,
        key_id,
        src,
        dst,
        aad=aad,
        suite_id=suite_id,
        chunk_size=chunk_size,
        stream_id_override=stream_id,
        salt_override=salt,
    )


def deterministic_seal_stream_kem(
    recipient_public: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    stream_id: bytes,
    aad: bytes = b"",
    suite_id: int = streaming.DEFAULT_STREAM_KEM_SUITE,
    chunk_size: int = streaming.DEFAULT_CHUNK_SIZE,
) -> int:
    _require_testkit_gate()
    return streaming._seal_stream_kem_internal(
        recipient_public,
        src,
        dst,
        aad=aad,
        suite_id=suite_id,
        chunk_size=chunk_size,
        stream_id_override=stream_id,
    )


def deterministic_split_secret(
    secret: bytes,
    *,
    threshold: int,
    total_shares: int,
    share_id: bytes,
    coeffs: bytes,
) -> list[bytes]:
    _require_testkit_gate()
    return shamir._split_secret_internal(
        secret,
        threshold=threshold,
        total_shares=total_shares,
        share_id_override=share_id,
        coeffs_override=coeffs,
    )
