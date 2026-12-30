"""Thin AEAD wrappers: AES-256-GCM and XChaCha20-Poly1305 (RFC 8439 / libsodium)."""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import CryptoError

AEAD_AES256_GCM = 1
AEAD_XCHACHA20_POLY1305 = 2

KEY_LEN = 32
TAG_LEN = 16
NONCE_LEN = {
    AEAD_AES256_GCM: 12,
    AEAD_XCHACHA20_POLY1305: 24,
}


class AEADFailure(Exception):
    """AEAD authentication failed."""


def encrypt(alg: int, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt and authenticate.  Returns ciphertext || 16-byte tag."""
    if len(key) != KEY_LEN:
        raise ValueError(f"AEAD key must be {KEY_LEN} bytes")
    if alg not in NONCE_LEN:
        raise ValueError("unknown AEAD algorithm")
    if len(nonce) != NONCE_LEN[alg]:
        raise ValueError(f"nonce must be {NONCE_LEN[alg]} bytes for this AEAD")
    if alg == AEAD_AES256_GCM:
        return AESGCM(key).encrypt(nonce, plaintext, aad)
    return crypto_aead_xchacha20poly1305_ietf_encrypt(
        bytes(plaintext), bytes(aad), bytes(nonce), bytes(key)
    )


def decrypt(alg: int, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Verify and decrypt ciphertext || tag.  Raises AEADFailure on any error."""
    if len(key) != KEY_LEN:
        raise ValueError(f"AEAD key must be {KEY_LEN} bytes")
    if alg not in NONCE_LEN:
        raise ValueError("unknown AEAD algorithm")
    if len(nonce) != NONCE_LEN[alg]:
        raise ValueError(f"nonce must be {NONCE_LEN[alg]} bytes for this AEAD")
    try:
        if alg == AEAD_AES256_GCM:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        return crypto_aead_xchacha20poly1305_ietf_decrypt(
            bytes(ciphertext), bytes(aad), bytes(nonce), bytes(key)
        )
    except (InvalidTag, CryptoError, ValueError) as exc:
        raise AEADFailure("AEAD authentication failed") from exc
