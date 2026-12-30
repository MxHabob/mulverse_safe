"""Hybrid post-quantum signatures: Ed25519 + ML-DSA-65 / ML-DSA-87.

Both signatures are mandatory: verification succeeds only if the classical
(Ed25519) *and* the post-quantum (ML-DSA) signature verify over the same
domain-separated message.  This keeps classical security if ML-DSA fails and
gives post-quantum unforgeability if Ed25519 is broken by a quantum computer.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from .errors import InvalidFormat, InvalidSignature

VERIFY_KEY_MAGIC = b"MQV1"
SIGNING_KEY_MAGIC = b"MQS1"
SIGNATURE_MAGIC = b"MQG1"

SUITE_ED25519_MLDSA65 = 1
SUITE_ED25519_MLDSA87 = 2

DOMAIN = b"MS-PQV-v1|signature\x00"
MLDSA_CONTEXT = b"MS-PQV-v1"

ED25519_KEY_LEN = 32
ED25519_SIG_LEN = 64
MLDSA_SEED_LEN = 32

# suite -> (private class, public class, public raw len, signature len)
_MLDSA = {
    SUITE_ED25519_MLDSA65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    SUITE_ED25519_MLDSA87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}

SIG_SUITE_NAMES = {
    SUITE_ED25519_MLDSA65: "Ed25519+ML-DSA-65",
    SUITE_ED25519_MLDSA87: "Ed25519+ML-DSA-87",
}


def verification_blob_size(suite: int) -> int:
    _, _, ml_pub_len, _ = _MLDSA[suite]
    return 4 + 1 + ED25519_KEY_LEN + ml_pub_len


def signature_size(suite: int) -> int:
    _, _, _, ml_sig_len = _MLDSA[suite]
    return 4 + 1 + ED25519_SIG_LEN + ml_sig_len


class HybridSigner:
    """A hybrid Ed25519 + ML-DSA signing key pair."""

    __slots__ = ("suite", "_ed", "_ml")

    def __init__(self, suite: int, secret_raw: bytes):
        if suite not in _MLDSA:
            raise ValueError("unknown signature suite")
        secret_raw = bytes(secret_raw)
        if len(secret_raw) != 2 * MLDSA_SEED_LEN:
            raise ValueError("invalid signing key length")
        priv_cls, _, _, _ = _MLDSA[suite]
        self.suite = suite
        self._ed = ed25519.Ed25519PrivateKey.from_private_bytes(secret_raw[:ED25519_KEY_LEN])
        self._ml = priv_cls.from_seed_bytes(secret_raw[ED25519_KEY_LEN:])

    @classmethod
    def generate(cls, suite: int = SUITE_ED25519_MLDSA65) -> "HybridSigner":
        if suite not in _MLDSA:
            raise ValueError("unknown signature suite")
        priv_cls, _, _, _ = _MLDSA[suite]
        ed = ed25519.Ed25519PrivateKey.generate()
        ml = priv_cls.generate()
        return cls(suite, ed.private_bytes_raw() + ml.private_bytes_raw())

    @classmethod
    def from_signing_blob(cls, blob: bytes) -> "HybridSigner":
        blob = bytes(blob)
        if len(blob) != 5 + 2 * MLDSA_SEED_LEN or blob[:4] != SIGNING_KEY_MAGIC:
            raise InvalidFormat("invalid signing key blob")
        suite = blob[4]
        if suite not in _MLDSA:
            raise InvalidFormat("unknown signature suite")
        return cls(suite, blob[5:])

    def signing_blob(self) -> bytes:
        return (
            SIGNING_KEY_MAGIC
            + bytes((self.suite,))
            + self._ed.private_bytes_raw()
            + self._ml.private_bytes_raw()
        )

    def verification_blob(self) -> bytes:
        return (
            VERIFY_KEY_MAGIC
            + bytes((self.suite,))
            + self._ed.public_key().public_bytes_raw()
            + self._ml.public_key().public_bytes_raw()
        )

    def sign(self, data: bytes) -> bytes:
        """Return a hybrid signature blob over ``data``."""
        message = DOMAIN + bytes(data)
        ed_sig = self._ed.sign(message)
        ml_sig = self._ml.sign(message, context=MLDSA_CONTEXT)
        return SIGNATURE_MAGIC + bytes((self.suite,)) + ed_sig + ml_sig


def parse_verification_blob(blob: bytes) -> tuple[int, bytes, bytes]:
    """Returns (suite, ed25519_public, mldsa_public)."""
    blob = bytes(blob)
    if len(blob) < 5 or blob[:4] != VERIFY_KEY_MAGIC:
        raise InvalidFormat("invalid verification key blob")
    suite = blob[4]
    if suite not in _MLDSA:
        raise InvalidFormat("unknown signature suite")
    _, _, ml_pub_len, _ = _MLDSA[suite]
    if len(blob) != 4 + 1 + ED25519_KEY_LEN + ml_pub_len:
        raise InvalidFormat("invalid verification key length")
    return suite, blob[5:5 + ED25519_KEY_LEN], blob[5 + ED25519_KEY_LEN:]


def verify(verification_blob: bytes, signature: bytes, data: bytes) -> None:
    """Verify a hybrid signature.  Raises InvalidSignature unless BOTH verify."""
    try:
        suite, ed_pub, ml_pub = parse_verification_blob(verification_blob)
    except InvalidFormat as exc:
        raise InvalidSignature("invalid verification key") from exc
    signature = bytes(signature)
    if len(signature) < 5 or signature[:4] != SIGNATURE_MAGIC:
        raise InvalidSignature("invalid signature blob")
    if signature[4] != suite:
        raise InvalidSignature("signature suite mismatch")

    _, pub_cls, _, ml_sig_len = _MLDSA[suite]
    expected_len = 4 + 1 + ED25519_SIG_LEN + ml_sig_len
    if len(signature) != expected_len:
        raise InvalidSignature("invalid signature length")

    ed_sig = signature[5:5 + ED25519_SIG_LEN]
    ml_sig = signature[5 + ED25519_SIG_LEN:]
    message = DOMAIN + bytes(data)

    try:
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(ed_sig, message)
        pub_cls.from_public_bytes(ml_pub).verify(ml_sig, message, context=MLDSA_CONTEXT)
    except (_CryptoInvalidSignature, ValueError) as exc:
        raise InvalidSignature("signature verification failed") from exc
