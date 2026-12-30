"""Hybrid post-quantum public-key envelope encryption (wire format MQN1).

Seal:
  1. Run the hybrid KEM (X-Wing or Composite-Max) against the recipient key.
  2. Derive enc_key || commit_key from the shared secret with HKDF-SHA-512,
     binding the complete header (suite, key id, KEM ciphertext, nonce).
  3. Encrypt with AES-256-GCM or XChaCha20-Poly1305; the AAD is
     ``header || caller_aad``.
  4. Append HMAC-SHA-256(commit_key, header || ciphertext) as a key-commitment
     tag, so a ciphertext cannot be valid under two different keys.

Wire format:
    magic "MQN1" | suite u8 | flags u8 | rid 8 | ct_X 32 | len(ct_M) u16 |
    ct_M | len(nonce) u8 | nonce | len(ct) u32 | ct || tag | commitment 32
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from . import aead
from .errors import DecryptionError, InvalidFormat, decryption_error
from .kdf import derive_material, split_okm
from .kem import (
    CIPHERTEXT_LEN,
    FAMILY_COMPOSITE_MAX,
    FAMILY_XWING,
    HybridKEM,
    encapsulate_to,
    join_ciphertext,
    parse_public_blob,
    split_ciphertext,
)

ENVELOPE_MAGIC = b"MQN1"
KEY_SCHEDULE_LABEL = b"MS-PQV-v1|envelope|key-schedule|"

SUITE_XWING_AES256GCM = 0x01
SUITE_XWING_XCHACHA20 = 0x02
SUITE_COMPOSITE1024_AES256GCM = 0x03
SUITE_COMPOSITE1024_XCHACHA20 = 0x04

SUITES: dict[int, tuple[int, int]] = {
    SUITE_XWING_AES256GCM: (FAMILY_XWING, aead.AEAD_AES256_GCM),
    SUITE_XWING_XCHACHA20: (FAMILY_XWING, aead.AEAD_XCHACHA20_POLY1305),
    SUITE_COMPOSITE1024_AES256GCM: (FAMILY_COMPOSITE_MAX, aead.AEAD_AES256_GCM),
    SUITE_COMPOSITE1024_XCHACHA20: (FAMILY_COMPOSITE_MAX, aead.AEAD_XCHACHA20_POLY1305),
}

DEFAULT_SUITE = SUITE_XWING_AES256GCM
SUITE_NAMES = {
    SUITE_XWING_AES256GCM: "X-Wing+AES-256-GCM",
    SUITE_XWING_XCHACHA20: "X-Wing+XChaCha20-Poly1305",
    SUITE_COMPOSITE1024_AES256GCM: "Composite-Max+AES-256-GCM",
    SUITE_COMPOSITE1024_XCHACHA20: "Composite-Max+XChaCha20-Poly1305",
}

_FIXED_OVERHEAD = 4 + 1 + 1 + 8 + 32 + 2 + 1 + 4 + 16 + 32  # without ct_M and nonce


def envelope_overhead(suite: int) -> int:
    """Total per-message overhead in bytes (header + tag + commitment)."""
    family, aead_alg = SUITES[suite]
    return (
        _FIXED_OVERHEAD
        + CIPHERTEXT_LEN[family]
        - 32  # ct_X is already counted in _FIXED_OVERHEAD
        + aead.NONCE_LEN[aead_alg]
    )


def _encode_header(suite: int, rid: bytes, ct_x: bytes, ct_m: bytes, nonce: bytes) -> bytes:
    return (
        ENVELOPE_MAGIC
        + bytes((suite, 0))
        + rid
        + ct_x
        + struct.pack(">H", len(ct_m))
        + ct_m
        + bytes((len(nonce),))
        + nonce
    )


def _parse_header(data: bytes) -> tuple[int, bytes, bytes, bytes, bytes, int, int]:
    """Parse an envelope header.

    Returns (suite, rid, ct_x, ct_m, nonce, header_end, ct_len).
    Raises InvalidFormat if the encoding is invalid.
    """
    data = bytes(data)
    if len(data) < _FIXED_OVERHEAD:
        raise InvalidFormat("envelope too short")
    if data[:4] != ENVELOPE_MAGIC:
        raise InvalidFormat("bad envelope magic")
    suite, flags = data[4], data[5]
    if suite not in SUITES:
        raise InvalidFormat("unknown suite")
    if flags != 0:
        raise InvalidFormat("unsupported flags")
    family, aead_alg = SUITES[suite]

    pos = 6
    rid = data[pos:pos + 8]
    pos += 8

    ct_x = data[pos:pos + 32]
    pos += 32

    (ct_m_len,) = struct.unpack_from(">H", data, pos)
    pos += 2
    expected_ct_m_len = CIPHERTEXT_LEN[family] - 32
    if ct_m_len != expected_ct_m_len:
        raise InvalidFormat("invalid KEM ciphertext length")
    if len(data) < pos + ct_m_len + 1:
        raise InvalidFormat("truncated KEM ciphertext")
    ct_m = data[pos:pos + ct_m_len]
    pos += ct_m_len

    nonce_len = data[pos]
    pos += 1
    if nonce_len != aead.NONCE_LEN[aead_alg]:
        raise InvalidFormat("invalid nonce length")
    if len(data) < pos + nonce_len + 4 + 16 + 32:
        raise InvalidFormat("truncated envelope header")
    nonce = data[pos:pos + nonce_len]
    pos += nonce_len
    header_end = pos

    (ct_len,) = struct.unpack_from(">I", data, pos)
    pos += 4
    if ct_len < 16:
        raise InvalidFormat("ciphertext shorter than AEAD tag")
    if len(data) != pos + ct_len + 32:
        raise InvalidFormat("envelope length mismatch")
    return suite, rid, ct_x, ct_m, nonce, header_end, ct_len


def envelope_info(envelope: bytes) -> dict:
    """Return public metadata about an envelope without decrypting it."""
    suite, rid, _, _, nonce, header_end, ct_len = _parse_header(envelope)
    return {
        "suite": suite,
        "suite_name": SUITE_NAMES[suite],
        "recipient_id": rid.hex(),
        "nonce": nonce.hex(),
        "header_len": header_end,
        "ciphertext_len": ct_len,
        "total_len": len(envelope),
    }


def seal(
    recipient_public: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    suite: int = DEFAULT_SUITE,
) -> bytes:
    """Encrypt ``plaintext`` to a recipient public-key blob."""
    if suite not in SUITES:
        raise ValueError("unknown suite")
    recipient_public = bytes(recipient_public)
    plaintext = bytes(plaintext)
    aad = bytes(aad)

    family, aead_alg = SUITES[suite]
    pub_family, _ = parse_public_blob(recipient_public)
    if pub_family != family:
        raise ValueError("recipient key family does not match suite")

    rid = hashlib.sha256(recipient_public).digest()[:8]
    _, ss, ct = encapsulate_to(recipient_public)
    ct_x, ct_m = split_ciphertext(family, ct)

    nonce = os.urandom(aead.NONCE_LEN[aead_alg])
    header = _encode_header(suite, rid, ct_x, ct_m, nonce)

    okm = derive_material(ss, header, KEY_SCHEDULE_LABEL, 64)
    enc_key, commit_key = split_okm(okm)

    ct_out = aead.encrypt(aead_alg, enc_key, nonce, plaintext, header + aad)
    commitment = hmac.new(commit_key, header + ct_out, hashlib.sha256).digest()
    return header + struct.pack(">I", len(ct_out)) + ct_out + commitment


def open_envelope(
    private_key: HybridKEM,
    envelope: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt an envelope.  Raises DecryptionError on failure."""
    envelope = bytes(envelope)
    aad = bytes(aad)
    try:
        suite, rid, ct_x, ct_m, nonce, header_end, ct_len = _parse_header(envelope)
    except InvalidFormat:
        raise decryption_error() from None

    family, aead_alg = SUITES[suite]
    if private_key.family != family:
        raise decryption_error() from None
    if not hmac.compare_digest(rid, private_key.recipient_id()):
        raise decryption_error() from None

    header = envelope[:header_end]
    ct_start = header_end + 4
    ct_out = envelope[ct_start:ct_start + ct_len]
    commitment = envelope[ct_start + ct_len:ct_start + ct_len + 32]

    try:
        ss = private_key.decapsulate(join_ciphertext(family, ct_x, ct_m))
    except Exception:  # malformed KEM ciphertext, low-order X25519 point, ...
        raise decryption_error() from None

    okm = derive_material(ss, header, KEY_SCHEDULE_LABEL, 64)
    enc_key, commit_key = split_okm(okm)

    expected = hmac.new(commit_key, header + ct_out, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, commitment):
        raise decryption_error() from None

    try:
        return aead.decrypt(aead_alg, enc_key, nonce, ct_out, header + aad)
    except aead.AEADFailure:
        raise decryption_error() from None
