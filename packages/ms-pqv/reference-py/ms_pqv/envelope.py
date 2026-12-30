"""MS-PQV v1 Authenticated Envelopes: MQN1-KEM & MQN1-Sym (Section 5).

Supports:
- MQN1-KEM (0x0101..0x0104): X-Wing or Composite-Max + HKDF-SHA-512 + AEAD + HMAC-SHA-256
- MQN1-Sym (0x0201..0x0202): 32-byte per-envelope salt + HKDF-SHA-512 + AEAD + HMAC-SHA-256
- Optional/Policy-Enforced Canonical Bucket Padding (FLAG_BUCKET_PADDED = 0x0001)
- LocalPolicy downgrade protection and unconditional MQR1 rejection
"""

from __future__ import annotations

import os
import struct

from . import aead
from .errors import (
    DecryptionError,
    InvalidFormat,
    PolicyViolation,
    decryption_error,
)
from .kdf import ct_eq, derive_header_bound_okm, hmac_sha256, sha256
from .kem import (
    CIPHERTEXT_LEN,
    FAMILY_COMPOSITE_MAX,
    FAMILY_XWING,
    HybridKEM,
    encapsulate_to,
    join_ciphertext,
    parse_public_blob,
    recipient_id_from_public_blob,
    split_ciphertext,
)
from .padding import MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad
from .suites import (
    DEFAULT_POLICY,
    DOM_MQN1_COMMIT,
    DOM_MQN1_KEM_KDF,
    DOM_MQN1_SYM_KDF,
    MAGIC_MQN1,
    MAX_MQN1_UNPADDED_PLAINTEXT,
    PROTOCOL_VERSION,
    SUITE_MQN1_COMPOSITE1024_AES256GCM,
    SUITE_MQN1_COMPOSITE1024_XCHACHA20,
    SUITE_MQN1_SYM_AES256GCM,
    SUITE_MQN1_SYM_XCHACHA20,
    SUITE_MQN1_XWING_AES256GCM,
    SUITE_MQN1_XWING_XCHACHA20,
    SUITE_NAMES,
    LocalPolicy,
    reject_if_reserved,
)

ENVELOPE_MAGIC = MAGIC_MQN1

FLAG_NONE = 0x0000
FLAG_BUCKET_PADDED = 0x0001
_ALLOWED_FLAGS_MASK = FLAG_BUCKET_PADDED

DEFAULT_KEM_SUITE = SUITE_MQN1_XWING_AES256GCM
DEFAULT_SYM_SUITE = SUITE_MQN1_SYM_AES256GCM

KEM_SUITES: dict[int, tuple[int, int]] = {
    SUITE_MQN1_XWING_AES256GCM: (FAMILY_XWING, aead.AEAD_AES256_GCM),
    SUITE_MQN1_XWING_XCHACHA20: (FAMILY_XWING, aead.AEAD_XCHACHA20_POLY1305),
    SUITE_MQN1_COMPOSITE1024_AES256GCM: (FAMILY_COMPOSITE_MAX, aead.AEAD_AES256_GCM),
    SUITE_MQN1_COMPOSITE1024_XCHACHA20: (FAMILY_COMPOSITE_MAX, aead.AEAD_XCHACHA20_POLY1305),
}

SYM_SUITES: dict[int, int] = {
    SUITE_MQN1_SYM_AES256GCM: aead.AEAD_AES256_GCM,
    SUITE_MQN1_SYM_XCHACHA20: aead.AEAD_XCHACHA20_POLY1305,
}

# MQN1-KEM fixed fields excluding ct_M and nonce:
# magic(4) + ver(1) + suite(2) + flags(2) + rid(8) + ct_x(32) + ct_m_len(2) + nonce_len(1)
# + ct_len(4) + tag(16) + commitment(32) = 104 B
_KEM_FIXED_OVERHEAD = 104

# MQN1-Sym fixed header: magic(4) + ver(1) + suite(2) + flags(2) + key_id(8) + salt(32) = 49 B
_SYM_HEADER_LEN = 49
_SYM_FIXED_OVERHEAD = _SYM_HEADER_LEN + 4 + aead.TAG_LEN + 32  # 101 B


def envelope_overhead(suite_id: int) -> int:
    """Fixed per-message byte overhead excluding optional Bucket Padding."""
    if suite_id in KEM_SUITES:
        family, aead_alg = KEM_SUITES[suite_id]
        return _KEM_FIXED_OVERHEAD + (CIPHERTEXT_LEN[family] - 32) + aead.NONCE_LEN[aead_alg]
    if suite_id in SYM_SUITES:
        return _SYM_FIXED_OVERHEAD
    raise ValueError("unknown MQN1 suite_id")


def _compute_commitment(
    commit_key: bytes,
    header_bytes: bytes,
    aad_hash: bytes,
    ct_and_tag: bytes,
) -> bytes:
    return hmac_sha256(
        commit_key,
        DOM_MQN1_COMMIT
        + header_bytes
        + aad_hash
        + struct.pack(">I", len(ct_and_tag))
        + ct_and_tag,
    )


def _encode_kem_header(
    suite_id: int,
    flags: int,
    rid: bytes,
    ct_x: bytes,
    ct_m: bytes,
    nonce: bytes,
) -> bytes:
    return (
        ENVELOPE_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, flags)
        + rid
        + ct_x
        + struct.pack(">H", len(ct_m))
        + ct_m
        + bytes((len(nonce),))
        + nonce
    )


def _encode_sym_header(
    suite_id: int,
    flags: int,
    key_id: bytes,
    envelope_salt: bytes,
) -> bytes:
    return (
        ENVELOPE_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, flags)
        + key_id
        + envelope_salt
    )


def _parse_mqn1(data: bytes) -> dict:
    """Strictly parse MQN1-KEM or MQN1-Sym wire framing; reject trailing bytes."""
    data = bytes(data)
    if len(data) >= 4:
        reject_if_reserved(data[:4])
    if len(data) < 9 or data[:4] != ENVELOPE_MAGIC:
        raise InvalidFormat("bad MQN1 magic or length")
    version, suite_id, flags = struct.unpack_from(">BHH", data, 4)
    reject_if_reserved(data[:4], suite_id)
    if version != PROTOCOL_VERSION:
        raise InvalidFormat("unsupported MQN1 version")
    if (flags & ~_ALLOWED_FLAGS_MASK) != 0:
        raise InvalidFormat("unknown MQN1 flags")

    if suite_id in KEM_SUITES:
        family, aead_alg = KEM_SUITES[suite_id]
        expected_ct_m_len = CIPHERTEXT_LEN[family] - 32
        expected_nonce_len = aead.NONCE_LEN[aead_alg]
        min_len = _KEM_FIXED_OVERHEAD + expected_ct_m_len + expected_nonce_len
        if len(data) < min_len:
            raise InvalidFormat("truncated MQN1-KEM envelope")

        pos = 9
        rid = data[pos:pos + 8]
        pos += 8
        ct_x = data[pos:pos + 32]
        pos += 32
        (ct_m_len,) = struct.unpack_from(">H", data, pos)
        pos += 2
        if ct_m_len != expected_ct_m_len:
            raise InvalidFormat("invalid KEM ciphertext length")
        ct_m = data[pos:pos + ct_m_len]
        pos += ct_m_len
        nonce_len = data[pos]
        pos += 1
        if nonce_len != expected_nonce_len:
            raise InvalidFormat("invalid nonce length")
        nonce = data[pos:pos + nonce_len]
        pos += nonce_len
        header_end = pos

        (ct_len,) = struct.unpack_from(">I", data, pos)
        pos += 4
        if ct_len < aead.TAG_LEN or len(data) != pos + ct_len + 32:
            raise InvalidFormat("MQN1-KEM ciphertext length mismatch or trailing bytes")

        return {
            "mode": "kem",
            "suite_id": suite_id,
            "flags": flags,
            "family": family,
            "aead_alg": aead_alg,
            "rid": rid,
            "ct_x": ct_x,
            "ct_m": ct_m,
            "nonce": nonce,
            "header_end": header_end,
            "ct_start": pos,
            "ct_len": ct_len,
        }

    if suite_id in SYM_SUITES:
        aead_alg = SYM_SUITES[suite_id]
        if len(data) < _SYM_FIXED_OVERHEAD:
            raise InvalidFormat("truncated MQN1-Sym envelope")
        key_id = data[9:17]
        envelope_salt = data[17:49]
        header_end = _SYM_HEADER_LEN
        (ct_len,) = struct.unpack_from(">I", data, header_end)
        pos = header_end + 4
        if ct_len < aead.TAG_LEN or len(data) != pos + ct_len + 32:
            raise InvalidFormat("MQN1-Sym ciphertext length mismatch or trailing bytes")

        return {
            "mode": "sym",
            "suite_id": suite_id,
            "flags": flags,
            "aead_alg": aead_alg,
            "key_id": key_id,
            "envelope_salt": envelope_salt,
            "header_end": header_end,
            "ct_start": pos,
            "ct_len": ct_len,
        }

    raise InvalidFormat("unknown MQN1 suite_id")


def inspect_envelope(envelope: bytes) -> dict:
    """Return non-secret public metadata from an MQN1 envelope without decrypting."""
    parsed = _parse_mqn1(envelope)
    info = {
        "mode": parsed["mode"],
        "suite_id": parsed["suite_id"],
        "suite_name": SUITE_NAMES[parsed["suite_id"]],
        "flags": parsed["flags"],
        "bucket_padded": bool(parsed["flags"] & FLAG_BUCKET_PADDED),
        "header_len": parsed["header_end"],
        "ciphertext_len": parsed["ct_len"],
        "total_len": len(envelope),
    }
    if parsed["mode"] == "kem":
        info["recipient_id"] = parsed["rid"].hex()
    else:
        info["key_id"] = parsed["key_id"].hex()
    return info


def _prepare_plaintext(plaintext: bytes, *, bucket_padding: bool) -> tuple[bytes, int]:
    plaintext = bytes(plaintext)
    if bucket_padding:
        if len(plaintext) > MAX_BUCKET_PLAINTEXT:
            raise ValueError(
                f"plaintext ({len(plaintext)} B) exceeds MAX_BUCKET_PLAINTEXT "
                f"({MAX_BUCKET_PLAINTEXT} B); use MQC1 streaming"
            )
        return bucket_pad(plaintext), FLAG_BUCKET_PADDED
    if len(plaintext) > MAX_MQN1_UNPADDED_PLAINTEXT:
        raise ValueError(
            f"plaintext ({len(plaintext)} B) exceeds MAX_MQN1_UNPADDED_PLAINTEXT "
            f"({MAX_MQN1_UNPADDED_PLAINTEXT} B); use MQC1 streaming"
        )
    return plaintext, FLAG_NONE


# ---------------------------------------------------------------------------
# MQN1-KEM Production API
# ---------------------------------------------------------------------------


def _seal_kem_internal(
    recipient_public: bytes,
    plaintext: bytes,
    *,
    aad: bytes,
    suite_id: int,
    bucket_padding: bool,
    nonce_override: bytes | None = None,
) -> bytes:
    if suite_id not in KEM_SUITES:
        raise ValueError("unknown MQN1-KEM suite_id")
    recipient_public = bytes(recipient_public)
    aad = bytes(aad)
    family, aead_alg = KEM_SUITES[suite_id]
    pub_family, _ = parse_public_blob(recipient_public)
    if pub_family != family:
        raise ValueError("recipient MQK1 family does not match suite_id")

    body, flags = _prepare_plaintext(plaintext, bucket_padding=bucket_padding)
    rid = recipient_id_from_public_blob(recipient_public)
    _, ss, ct_raw = encapsulate_to(recipient_public)
    ct_x, ct_m = split_ciphertext(family, ct_raw)

    nonce_len = aead.NONCE_LEN[aead_alg]
    if nonce_override is not None:
        if len(nonce_override) != nonce_len:
            raise ValueError("invalid testkit nonce length")
        nonce = bytes(nonce_override)
    else:
        nonce = os.urandom(nonce_len)

    header_bytes = _encode_kem_header(suite_id, flags, rid, ct_x, ct_m, nonce)
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(ss, header_bytes, aad_hash, DOM_MQN1_KEM_KDF, 64)
    enc_key, commit_key = okm[:32], okm[32:]

    ct_and_tag = aead.encrypt(aead_alg, enc_key, nonce, body, header_bytes + aad)
    commitment = _compute_commitment(commit_key, header_bytes, aad_hash, ct_and_tag)
    return header_bytes + struct.pack(">I", len(ct_and_tag)) + ct_and_tag + commitment


def seal_kem(
    recipient_public: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    suite_id: int = DEFAULT_KEM_SUITE,
    bucket_padding: bool = False,
) -> bytes:
    """Seal plaintext to an MQK1 public key using MQN1-KEM (OS CSPRNG only)."""
    return _seal_kem_internal(
        recipient_public,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        nonce_override=None,
    )


def open_kem(
    private_key: HybridKEM,
    envelope: bytes,
    *,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Authenticate and decrypt an MQN1-KEM envelope under LocalPolicy."""
    envelope = bytes(envelope)
    aad = bytes(aad)
    try:
        parsed = _parse_mqn1(envelope)
    except InvalidFormat:
        raise decryption_error() from None

    if parsed["mode"] != "kem":
        raise decryption_error() from None

    suite_id = parsed["suite_id"]
    flags = parsed["flags"]
    is_padded = bool(flags & FLAG_BUCKET_PADDED)

    if suite_id not in policy.allowed_kem_suites:
        raise PolicyViolation(f"MQN1-KEM suite 0x{suite_id:04x} disallowed by LocalPolicy")
    if policy.require_bucket_padding and not is_padded:
        raise PolicyViolation("LocalPolicy requires Canonical Bucket Padding on MQN1")

    plain_max = MAX_BUCKET_PLAINTEXT + 4 if is_padded else policy.max_mqn1_unpadded_len
    if parsed["ct_len"] - aead.TAG_LEN > plain_max:
        raise PolicyViolation("MQN1 ciphertext exceeds LocalPolicy plaintext bound")

    family = parsed["family"]
    aead_alg = parsed["aead_alg"]
    if private_key.family != family:
        raise decryption_error() from None
    if not ct_eq(parsed["rid"], private_key.recipient_id()):
        raise decryption_error() from None

    header_bytes = envelope[:parsed["header_end"]]
    ct_start = parsed["ct_start"]
    ct_len = parsed["ct_len"]
    ct_and_tag = envelope[ct_start:ct_start + ct_len]
    commitment = envelope[ct_start + ct_len:ct_start + ct_len + 32]

    try:
        ss = private_key.decapsulate(join_ciphertext(family, parsed["ct_x"], parsed["ct_m"]))
    except Exception:
        raise decryption_error() from None

    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(ss, header_bytes, aad_hash, DOM_MQN1_KEM_KDF, 64)
    enc_key, commit_key = okm[:32], okm[32:]

    expected_commit = _compute_commitment(commit_key, header_bytes, aad_hash, ct_and_tag)
    if not ct_eq(expected_commit, commitment):
        raise decryption_error() from None

    try:
        body = aead.decrypt(aead_alg, enc_key, parsed["nonce"], ct_and_tag, header_bytes + aad)
    except aead.AEADFailure:
        raise decryption_error() from None

    if is_padded:
        return bucket_unpad(body)
    return body


# ---------------------------------------------------------------------------
# MQN1-Sym Production API
# ---------------------------------------------------------------------------


def _seal_sym_internal(
    sym_key: bytes,
    key_id: bytes,
    plaintext: bytes,
    *,
    aad: bytes,
    suite_id: int,
    bucket_padding: bool,
    salt_override: bytes | None = None,
) -> bytes:
    sym_key = bytes(sym_key)
    key_id = bytes(key_id)
    aad = bytes(aad)
    if len(sym_key) != 32:
        raise ValueError("sym_key must be 32 bytes")
    if len(key_id) != 8:
        raise ValueError("key_id must be 8 bytes")
    if suite_id not in SYM_SUITES:
        raise ValueError("unknown MQN1-Sym suite_id")

    aead_alg = SYM_SUITES[suite_id]
    nonce_len = aead.NONCE_LEN[aead_alg]
    body, flags = _prepare_plaintext(plaintext, bucket_padding=bucket_padding)

    if salt_override is not None:
        if len(salt_override) != 32:
            raise ValueError("invalid testkit salt length")
        envelope_salt = bytes(salt_override)
    else:
        envelope_salt = os.urandom(32)

    header_bytes = _encode_sym_header(suite_id, flags, key_id, envelope_salt)
    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        sym_key, header_bytes, aad_hash, DOM_MQN1_SYM_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    ct_and_tag = aead.encrypt(aead_alg, enc_key, nonce, body, header_bytes + aad)
    commitment = _compute_commitment(commit_key, header_bytes, aad_hash, ct_and_tag)
    return header_bytes + struct.pack(">I", len(ct_and_tag)) + ct_and_tag + commitment


def seal_sym(
    sym_key: bytes,
    key_id: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    suite_id: int = DEFAULT_SYM_SUITE,
    bucket_padding: bool = True,
) -> bytes:
    """Seal plaintext under a 256-bit symmetric key using MQN1-Sym (OS CSPRNG salt)."""
    return _seal_sym_internal(
        sym_key,
        key_id,
        plaintext,
        aad=aad,
        suite_id=suite_id,
        bucket_padding=bucket_padding,
        salt_override=None,
    )


def open_sym(
    sym_key: bytes,
    envelope: bytes,
    *,
    expected_key_id: bytes | None = None,
    aad: bytes = b"",
    policy: LocalPolicy = DEFAULT_POLICY,
) -> bytes:
    """Authenticate and decrypt an MQN1-Sym envelope under LocalPolicy."""
    sym_key = bytes(sym_key)
    if len(sym_key) != 32:
        raise ValueError("sym_key must be 32 bytes")
    envelope = bytes(envelope)
    aad = bytes(aad)
    try:
        parsed = _parse_mqn1(envelope)
    except InvalidFormat:
        raise decryption_error() from None

    if parsed["mode"] != "sym":
        raise decryption_error() from None

    suite_id = parsed["suite_id"]
    flags = parsed["flags"]
    is_padded = bool(flags & FLAG_BUCKET_PADDED)

    if suite_id not in policy.allowed_sym_suites:
        raise PolicyViolation(f"MQN1-Sym suite 0x{suite_id:04x} disallowed by LocalPolicy")
    if policy.require_bucket_padding and not is_padded:
        raise PolicyViolation("LocalPolicy requires Canonical Bucket Padding on MQN1")

    plain_max = MAX_BUCKET_PLAINTEXT + 4 if is_padded else policy.max_mqn1_unpadded_len
    if parsed["ct_len"] - aead.TAG_LEN > plain_max:
        raise PolicyViolation("MQN1 ciphertext exceeds LocalPolicy plaintext bound")

    if expected_key_id is not None:
        if len(expected_key_id) != 8 or not ct_eq(parsed["key_id"], bytes(expected_key_id)):
            raise decryption_error() from None

    aead_alg = parsed["aead_alg"]
    nonce_len = aead.NONCE_LEN[aead_alg]
    header_bytes = envelope[:parsed["header_end"]]
    ct_start = parsed["ct_start"]
    ct_len = parsed["ct_len"]
    ct_and_tag = envelope[ct_start:ct_start + ct_len]
    commitment = envelope[ct_start + ct_len:ct_start + ct_len + 32]

    aad_hash = sha256(aad)
    okm = derive_header_bound_okm(
        sym_key, header_bytes, aad_hash, DOM_MQN1_SYM_KDF, 64 + nonce_len
    )
    enc_key, commit_key, nonce = okm[:32], okm[32:64], okm[64:]

    expected_commit = _compute_commitment(commit_key, header_bytes, aad_hash, ct_and_tag)
    if not ct_eq(expected_commit, commitment):
        raise decryption_error() from None

    try:
        body = aead.decrypt(aead_alg, enc_key, nonce, ct_and_tag, header_bytes + aad)
    except aead.AEADFailure:
        raise decryption_error() from None

    if is_padded:
        return bucket_unpad(body)
    return body
