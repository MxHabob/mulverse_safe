"""MS-PQV v1 Mandatory Hybrid Signatures: MQG1 (Ed25519 + ML-DSA-65 / ML-DSA-87).

Matches packages/ms-pqv/spec/MS_PQV_V1_SPEC.md Section 6:
- Both Ed25519 (strict RFC 8032 / small-order rejection) AND ML-DSA (FIPS 204
  with explicit context b"MS-PQV-v1|mqg1") are mandatory and verified without
  short-circuit leakage.
- Canonical binary wire header carries key_id (16 B), domain_purpose (1..=64 B),
  and optional not_before/expires_at, nonce[16], counter: u64.
- Deterministic VerifyContext: never reads system wall-clock time internally.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from .errors import InvalidFormat, InvalidSignature, PolicyViolation
from .kdf import ct_eq, sha256, sha512
from .suites import (
    DEFAULT_POLICY,
    DOM_KID,
    DOM_MQG1_MLDSA_CONTEXT,
    DOM_MQG1_SIG,
    MAGIC_MQG1,
    MAGIC_MQS1,
    MAGIC_MQV1,
    PROTOCOL_VERSION,
    SUITE_MQG1_ED25519_MLDSA65,
    SUITE_MQG1_ED25519_MLDSA87,
    LocalPolicy,
    reject_if_reserved,
)

VERIFY_KEY_MAGIC = MAGIC_MQV1
SIGNING_KEY_MAGIC = MAGIC_MQS1
SIGNATURE_MAGIC = MAGIC_MQG1

FLAG_HAS_TIME_BOUNDS = 0x0001
FLAG_HAS_NONCE = 0x0002
FLAG_HAS_COUNTER = 0x0004
_ALLOWED_SIG_FLAGS = FLAG_HAS_TIME_BOUNDS | FLAG_HAS_NONCE | FLAG_HAS_COUNTER

ED25519_KEY_LEN = 32
ED25519_SIG_LEN = 64
MLDSA_SEED_LEN = 32
KEY_ID_LEN = 16
NONCE_LEN = 16
_ZERO_16 = b"\x00" * 16

_DOMAIN_RE = re.compile(rb"^[a-z0-9._-]{1,64}$")

# Ed25519 field prime p = 2^255 - 19 and group order L
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

# All 8 Edwards25519 small-order torsion points (orders 1, 2, 4, 8)
_ED25519_WEAK_POINTS = frozenset({
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
})

_MLDSA = {
    SUITE_MQG1_ED25519_MLDSA65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    SUITE_MQG1_ED25519_MLDSA87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}


def _is_weak_or_noncanonical_ed25519_pk(pk: bytes) -> bool:
    if len(pk) != 32:
        return True
    if pk in _ED25519_WEAK_POINTS:
        return True
    y_val = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    return y_val >= _ED25519_P


def _is_strict_ed25519_sig(sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    r_bytes = sig[:32]
    if r_bytes in _ED25519_WEAK_POINTS:
        return False
    r_y = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
    if r_y >= _ED25519_P:
        return False
    s_val = int.from_bytes(sig[32:], "little")
    return s_val < _ED25519_L


def _validate_domain(domain: str | bytes) -> bytes:
    raw = domain.encode("ascii") if isinstance(domain, str) else bytes(domain)
    if not _DOMAIN_RE.match(raw):
        raise ValueError("domain_purpose must match ^[a-z0-9._-]{1,64}$")
    return raw


def key_id_from_verification_blob(mqv1_blob: bytes) -> bytes:
    """Canonical 16-byte domain-separated key_id for an MQV1 blob."""
    parse_verification_blob(mqv1_blob)
    return sha256(DOM_KID + bytes(mqv1_blob))[:KEY_ID_LEN]


def verification_blob_size(suite_id: int) -> int:
    _, _, ml_pub_len, _ = _MLDSA[suite_id]
    return 4 + 1 + 2 + ED25519_KEY_LEN + ml_pub_len


def signing_blob_size() -> int:
    return 4 + 1 + 2 + ED25519_KEY_LEN + MLDSA_SEED_LEN  # 71 B


def parse_verification_blob(blob: bytes) -> tuple[int, bytes, bytes]:
    """Strictly validate an MQV1 blob. Returns (suite_id, ed25519_pk, mldsa_pk)."""
    blob = bytes(blob)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])
    if len(blob) < 7 or blob[:4] != VERIFY_KEY_MAGIC:
        raise InvalidFormat("invalid MQV1 magic or length")
    version, suite_id = struct.unpack_from(">BH", blob, 4)
    reject_if_reserved(blob[:4], suite_id)
    if version != PROTOCOL_VERSION:
        raise InvalidFormat("unsupported MQV1 version")
    if suite_id not in _MLDSA:
        raise InvalidFormat("unknown MQV1 suite_id")
    _, _, ml_pub_len, _ = _MLDSA[suite_id]
    if len(blob) != 7 + ED25519_KEY_LEN + ml_pub_len:
        raise InvalidFormat("invalid MQV1 length")
    ed_pub = blob[7:7 + ED25519_KEY_LEN]
    ml_pub = blob[7 + ED25519_KEY_LEN:]
    if _is_weak_or_noncanonical_ed25519_pk(ed_pub):
        raise InvalidFormat("weak or non-canonical Ed25519 public key rejected")
    return suite_id, ed_pub, ml_pub


def parse_signing_blob(blob: bytes) -> tuple[int, bytes, bytes]:
    """Strictly validate an MQS1 blob. Returns (suite_id, ed25519_seed, mldsa_seed)."""
    blob = bytes(blob)
    if len(blob) >= 4:
        reject_if_reserved(blob[:4])
    if len(blob) != signing_blob_size() or blob[:4] != SIGNING_KEY_MAGIC:
        raise InvalidFormat("invalid MQS1 magic or length")
    version, suite_id = struct.unpack_from(">BH", blob, 4)
    reject_if_reserved(blob[:4], suite_id)
    if version != PROTOCOL_VERSION or suite_id not in _MLDSA:
        raise InvalidFormat("unsupported MQS1 version or suite_id")
    return suite_id, blob[7:39], blob[39:71]


@dataclass(frozen=True)
class VerifyContext:
    """Explicit deterministic verification context (never reads wall-clock internally)."""

    expected_domain: str
    now_unix: int | None = None
    max_clock_skew_secs: int = 0
    require_time_bounds: bool = False
    allow_unchecked_time_bounds: bool = False
    expected_nonce: bytes | None = None
    min_counter: int | None = None


@dataclass(frozen=True)
class VerifiedMetadata:
    """Authenticated metadata returned upon successful MQG1 verification."""

    suite_id: int
    key_id: bytes
    domain_purpose: str
    not_before: int | None
    expires_at: int | None
    nonce: bytes | None
    counter: int | None


def _encode_sig_header(
    *,
    suite_id: int,
    key_id: bytes,
    domain_bytes: bytes,
    not_before: int | None,
    expires_at: int | None,
    nonce: bytes | None,
    counter: int | None,
) -> bytes:
    flags = 0
    opt = bytearray()
    if not_before is not None or expires_at is not None:
        if not_before is None or expires_at is None:
            raise ValueError("not_before and expires_at must both be set")
        if not (0 <= not_before <= expires_at) or expires_at == 0:
            raise ValueError("invalid time bounds (require 0 <= not_before <= expires_at and expires_at > 0)")
        flags |= FLAG_HAS_TIME_BOUNDS
        opt += struct.pack(">QQ", not_before, expires_at)
    if nonce is not None:
        nonce = bytes(nonce)
        if len(nonce) != NONCE_LEN or ct_eq(nonce, _ZERO_16):
            raise ValueError("nonce must be 16 non-zero bytes")
        flags |= FLAG_HAS_NONCE
        opt += nonce
    if counter is not None:
        if not (0 <= counter < (1 << 64)):
            raise ValueError("counter must fit in u64")
        flags |= FLAG_HAS_COUNTER
        opt += struct.pack(">Q", counter)

    return (
        SIGNATURE_MAGIC
        + struct.pack(">BHH", PROTOCOL_VERSION, suite_id, flags)
        + key_id
        + bytes((len(domain_bytes),))
        + domain_bytes
        + bytes(opt)
    )


def _signing_input(sig_header_bytes: bytes, payload: bytes) -> bytes:
    payload_digest = sha512(payload)
    return (
        DOM_MQG1_SIG
        + struct.pack(">I", len(sig_header_bytes))
        + sig_header_bytes
        + payload_digest
    )


def _parse_mqg1(signature: bytes) -> dict:
    signature = bytes(signature)
    if len(signature) >= 4:
        reject_if_reserved(signature[:4])
    if len(signature) < 26 or signature[:4] != SIGNATURE_MAGIC:
        raise InvalidFormat("invalid MQG1 magic or length")
    version, suite_id, flags = struct.unpack_from(">BHH", signature, 4)
    reject_if_reserved(signature[:4], suite_id)
    if version != PROTOCOL_VERSION:
        raise InvalidFormat("unsupported MQG1 version")
    if suite_id not in _MLDSA:
        raise InvalidFormat("unknown MQG1 suite_id")
    if (flags & ~_ALLOWED_SIG_FLAGS) != 0:
        raise InvalidFormat("unknown MQG1 flags")

    pos = 9
    key_id = signature[pos:pos + KEY_ID_LEN]
    pos += KEY_ID_LEN

    domain_len = signature[pos]
    pos += 1
    if not (1 <= domain_len <= 64) or len(signature) < pos + domain_len:
        raise InvalidFormat("invalid MQG1 domain_len")
    domain_bytes = signature[pos:pos + domain_len]
    if not _DOMAIN_RE.match(domain_bytes):
        raise InvalidFormat("invalid MQG1 domain_purpose characters")
    pos += domain_len

    not_before = None
    expires_at = None
    if flags & FLAG_HAS_TIME_BOUNDS:
        if len(signature) < pos + 16:
            raise InvalidFormat("truncated MQG1 time bounds")
        not_before, expires_at = struct.unpack_from(">QQ", signature, pos)
        if expires_at == 0 or not_before > expires_at:
            raise InvalidFormat("invalid MQG1 time bounds")
        pos += 16

    nonce = None
    if flags & FLAG_HAS_NONCE:
        if len(signature) < pos + NONCE_LEN:
            raise InvalidFormat("truncated MQG1 nonce")
        nonce = signature[pos:pos + NONCE_LEN]
        if ct_eq(nonce, _ZERO_16):
            raise InvalidFormat("all-zero MQG1 nonce rejected")
        pos += NONCE_LEN

    counter = None
    if flags & FLAG_HAS_COUNTER:
        if len(signature) < pos + 8:
            raise InvalidFormat("truncated MQG1 counter")
        (counter,) = struct.unpack_from(">Q", signature, pos)
        pos += 8

    header_end = pos
    _, _, _, ml_sig_len = _MLDSA[suite_id]
    if len(signature) != header_end + ED25519_SIG_LEN + ml_sig_len:
        raise InvalidFormat("MQG1 length mismatch or trailing bytes")

    ed_sig = signature[header_end:header_end + ED25519_SIG_LEN]
    ml_sig = signature[header_end + ED25519_SIG_LEN:]
    return {
        "suite_id": suite_id,
        "flags": flags,
        "key_id": key_id,
        "domain_bytes": domain_bytes,
        "not_before": not_before,
        "expires_at": expires_at,
        "nonce": nonce,
        "counter": counter,
        "header_bytes": signature[:header_end],
        "ed_sig": ed_sig,
        "ml_sig": ml_sig,
    }


class HybridSigner:
    """Mandatory hybrid Ed25519 + ML-DSA-65/87 signing key pair (MQS1 / MQV1)."""

    __slots__ = ("suite_id", "_ed", "_ml", "_vk_blob", "_key_id")

    def __init__(self, suite_id: int, ed_seed: bytes, ml_seed: bytes):
        if suite_id not in _MLDSA:
            raise ValueError("unknown MQG1 suite_id")
        ed_seed = bytes(ed_seed)
        ml_seed = bytes(ml_seed)
        if len(ed_seed) != ED25519_KEY_LEN or len(ml_seed) != MLDSA_SEED_LEN:
            raise ValueError("signing key seeds must be 32 bytes each")
        priv_cls, _, _, _ = _MLDSA[suite_id]
        self.suite_id = suite_id
        self._ed = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
        self._ml = priv_cls.from_seed_bytes(ml_seed)
        self._vk_blob = (
            VERIFY_KEY_MAGIC
            + struct.pack(">BH", PROTOCOL_VERSION, self.suite_id)
            + self._ed.public_key().public_bytes_raw()
            + self._ml.public_key().public_bytes_raw()
        )
        self._key_id = sha256(DOM_KID + self._vk_blob)[:KEY_ID_LEN]

    @classmethod
    def generate(cls, suite_id: int = SUITE_MQG1_ED25519_MLDSA65) -> "HybridSigner":
        if suite_id not in _MLDSA:
            raise ValueError("unknown MQG1 suite_id")
        priv_cls, _, _, _ = _MLDSA[suite_id]
        ed = ed25519.Ed25519PrivateKey.generate()
        ml = priv_cls.generate()
        return cls(suite_id, ed.private_bytes_raw(), ml.private_bytes_raw())

    @classmethod
    def from_signing_blob(cls, blob: bytes) -> "HybridSigner":
        suite_id, ed_seed, ml_seed = parse_signing_blob(blob)
        return cls(suite_id, ed_seed, ml_seed)

    def signing_blob(self) -> bytes:
        return (
            SIGNING_KEY_MAGIC
            + struct.pack(">BH", PROTOCOL_VERSION, self.suite_id)
            + self._ed.private_bytes_raw()
            + self._ml.private_bytes_raw()
        )

    def verification_blob(self) -> bytes:
        return self._vk_blob

    def key_id(self) -> bytes:
        return self._key_id

    def sign(
        self,
        payload: bytes,
        *,
        domain_purpose: str,
        not_before: int | None = None,
        expires_at: int | None = None,
        nonce: bytes | None = None,
        counter: int | None = None,
    ) -> bytes:
        """Produce a mandatory hybrid MQG1 signature over payload and metadata."""
        domain_bytes = _validate_domain(domain_purpose)
        sig_header = _encode_sig_header(
            suite_id=self.suite_id,
            key_id=self._key_id,
            domain_bytes=domain_bytes,
            not_before=not_before,
            expires_at=expires_at,
            nonce=nonce,
            counter=counter,
        )
        msg = _signing_input(sig_header, bytes(payload))
        ed_sig = self._ed.sign(msg)
        ml_sig = self._ml.sign(msg, context=DOM_MQG1_MLDSA_CONTEXT)
        return sig_header + ed_sig + ml_sig


def verify(
    verification_blob: bytes,
    signature: bytes,
    payload: bytes,
    *,
    ctx: VerifyContext,
    policy: LocalPolicy = DEFAULT_POLICY,
) -> VerifiedMetadata:
    """Verify an MQG1 signature under VerifyContext and LocalPolicy.

    Executes BOTH Ed25519 (strict) AND ML-DSA verification unconditionally
    without short-circuit leakage; raises InvalidSignature unless both pass.
    """
    try:
        vk_suite, ed_pub, ml_pub = parse_verification_blob(verification_blob)
        parsed = _parse_mqg1(signature)
    except InvalidFormat:
        raise InvalidSignature("invalid signature or verification key") from None

    suite_id = parsed["suite_id"]
    if suite_id not in policy.allowed_sig_suites:
        raise PolicyViolation(f"MQG1 suite 0x{suite_id:04x} disallowed by LocalPolicy")

    if suite_id != vk_suite:
        raise InvalidSignature("signature verification failed")

    canonical_kid = sha256(DOM_KID + bytes(verification_blob))[:KEY_ID_LEN]
    if not ct_eq(parsed["key_id"], canonical_kid):
        raise InvalidSignature("signature verification failed")

    expected_domain_bytes = _validate_domain(ctx.expected_domain)
    if not ct_eq(parsed["domain_bytes"], expected_domain_bytes):
        raise InvalidSignature("signature verification failed")

    # Deterministic time-bound validation
    has_time = bool(parsed["flags"] & FLAG_HAS_TIME_BOUNDS)
    if ctx.require_time_bounds and not has_time:
        raise InvalidSignature("signature verification failed")
    if has_time:
        if ctx.now_unix is None:
            if not ctx.allow_unchecked_time_bounds:
                raise InvalidSignature("signature verification failed")
        else:
            skew = max(0, int(ctx.max_clock_skew_secs))
            nb = parsed["not_before"]
            exp = parsed["expires_at"]
            if ctx.now_unix + skew < nb or ctx.now_unix > exp + skew:
                raise InvalidSignature("signature verification failed")

    # Nonce & monotonic counter claim validation
    if ctx.expected_nonce is not None:
        if parsed["nonce"] is None or len(ctx.expected_nonce) != NONCE_LEN:
            raise InvalidSignature("signature verification failed")
        if not ct_eq(parsed["nonce"], bytes(ctx.expected_nonce)):
            raise InvalidSignature("signature verification failed")

    if ctx.min_counter is not None:
        if parsed["counter"] is None or parsed["counter"] < ctx.min_counter:
            raise InvalidSignature("signature verification failed")

    msg = _signing_input(parsed["header_bytes"], bytes(payload))
    _, pub_cls, _, _ = _MLDSA[suite_id]

    # Unconditional dual verification — NEVER short-circuit before running both.
    ed_ok = False
    if _is_strict_ed25519_sig(parsed["ed_sig"]):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(parsed["ed_sig"], msg)
            ed_ok = True
        except (_CryptoInvalidSignature, ValueError):
            ed_ok = False

    ml_ok = False
    try:
        pub_cls.from_public_bytes(ml_pub).verify(
            parsed["ml_sig"], msg, context=DOM_MQG1_MLDSA_CONTEXT
        )
        ml_ok = True
    except (_CryptoInvalidSignature, ValueError):
        ml_ok = False

    if not (ed_ok and ml_ok):
        raise InvalidSignature("signature verification failed")

    return VerifiedMetadata(
        suite_id=suite_id,
        key_id=parsed["key_id"],
        domain_purpose=parsed["domain_bytes"].decode("ascii"),
        not_before=parsed["not_before"],
        expires_at=parsed["expires_at"],
        nonce=parsed["nonce"],
        counter=parsed["counter"],
    )
