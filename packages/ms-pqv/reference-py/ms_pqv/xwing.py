"""X-Wing: X25519 + ML-KEM-768 hybrid KEM.

Implements draft-connolly-cfrg-xwing-kem-11 (September 2026):
https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11

X-Wing is a general-purpose PQ/T hybrid KEM.  Its combiner binds both shared
secrets, the X25519 ciphertext and the X25519 public key under a SHA3-256
domain label.  The scheme is IND-CCA secure if SHA3 is secure and *either*
  X25519 or ML-KEM-768 is secure.

The implementation composes OpenSSL primitives exposed by ``cryptography``;
it is a reference implementation and has not been independently audited.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

#: Six-byte ASCII label from the X-Wing specification.
XWING_LABEL = b"\\.//^\\"
assert XWING_LABEL.hex() == "5c2e2f2f5e5c"

MLKEM_PUBLIC_KEY_LEN = 1184
MLKEM_CIPHERTEXT_LEN = 1088
MLKEM_SEED_LEN = 64
X25519_KEY_LEN = 32
XWING_PUBLIC_KEY_LEN = MLKEM_PUBLIC_KEY_LEN + X25519_KEY_LEN  # 1216
XWING_CIPHERTEXT_LEN = MLKEM_CIPHERTEXT_LEN + X25519_KEY_LEN  # 1120
XWING_SEED_LEN = 32
_EXPANDED_LEN = 96  # 64-byte ML-KEM seed (d || z) + 32-byte X25519 scalar


def expand_seed(seed: bytes) -> tuple[mlkem.MLKEM768PrivateKey, x25519.X25519PrivateKey]:
    """Expand a 32-byte X-Wing seed into the ML-KEM and X25519 private keys."""
    if len(seed) != XWING_SEED_LEN:
        raise ValueError(f"X-Wing seed must be {XWING_SEED_LEN} bytes")
    expanded = hashlib.shake_256(seed).digest(_EXPANDED_LEN)
    sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:MLKEM_SEED_LEN])
    sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[MLKEM_SEED_LEN:])
    return sk_m, sk_x


def public_from_seed(seed: bytes) -> bytes:
    """Derive the 1216-byte X-Wing encapsulation key from a seed."""
    sk_m, sk_x = expand_seed(seed)
    return (
        sk_m.public_key().public_bytes_raw()
        + sk_x.public_key().public_bytes_raw()
    )


def combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    """X-Wing combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)."""
    if not (
        len(ss_m) == 32
        and len(ss_x) == 32
        and len(ct_x) == 32
        and len(pk_x) == 32
    ):
        raise ValueError("invalid X-Wing combiner input length")
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def generate() -> tuple[bytes, bytes]:
    """Return (32-byte seed, 1216-byte encapsulation key)."""
    seed = os.urandom(XWING_SEED_LEN)
    return seed, public_from_seed(seed)


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to an X-Wing public key.  Returns (shared_secret, ciphertext)."""
    if len(public_key) != XWING_PUBLIC_KEY_LEN:
        raise ValueError(f"X-Wing public key must be {XWING_PUBLIC_KEY_LEN} bytes")
    pk_m = public_key[:MLKEM_PUBLIC_KEY_LEN]
    pk_x = public_key[MLKEM_PUBLIC_KEY_LEN:]

    ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()

    eph = x25519.X25519PrivateKey.generate()
    ct_x = eph.public_key().public_bytes_raw()
    ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))

    ss = combiner(ss_m, ss_x, ct_x, pk_x)
    return ss, ct_m + ct_x


def decapsulate(seed: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate an X-Wing ciphertext.  Returns the 32-byte shared secret."""
    if len(ciphertext) != XWING_CIPHERTEXT_LEN:
        raise ValueError(f"X-Wing ciphertext must be {XWING_CIPHERTEXT_LEN} bytes")
    sk_m, sk_x = expand_seed(seed)
    ct_m = ciphertext[:MLKEM_CIPHERTEXT_LEN]
    ct_x = ciphertext[MLKEM_CIPHERTEXT_LEN:]

    ss_m = sk_m.decapsulate(ct_m)
    ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    pk_x = sk_x.public_key().public_bytes_raw()

    return combiner(ss_m, ss_x, ct_x, pk_x)
