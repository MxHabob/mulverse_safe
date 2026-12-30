"""ms_pqv — Mulverse Safe Post-Quantum Vault Protocol (MS-PQV v1) Python reference oracle.

Built ONLY from standardized / widely analyzed primitives:

* X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-11)
* Composite-Max (X25519 + ML-KEM-1024, SP 800-227 section 4.6.2 combiner)
* AES-256-GCM, XChaCha20-Poly1305
* HKDF-SHA-512 / HKDF-SHA-256
* Argon2id
* Ed25519 + ML-DSA-65 / ML-DSA-87

WARNING: this is a reference implementation for study, testing and
benchmarking.  It has not been audited and Python does not provide
constant-time guarantees.  Production systems should use vetted libraries
(OpenSSL 3.5+, AWS-LC, BoringSSL, libsodium, liboqs, mlkem-native, RustCrypto).
"""

from .aead import AEAD_AES256_GCM, AEAD_XCHACHA20_POLY1305
from .chunked import DEFAULT_CHUNK_SIZE, open_chunks, seal_chunks
from .envelope import (
    DEFAULT_SUITE,
    ENVELOPE_MAGIC,
    SUITE_COMPOSITE1024_AES256GCM,
    SUITE_COMPOSITE1024_XCHACHA20,
    SUITE_NAMES,
    SUITE_XWING_AES256GCM,
    SUITE_XWING_XCHACHA20,
    envelope_info,
    envelope_overhead,
    open_envelope,
    seal,
)
from .errors import DecryptionError, InvalidFormat, InvalidSignature, MsPqvError
from .kem import (
    FAMILY_COMPOSITE_MAX,
    FAMILY_XWING,
    HybridKEM,
    encapsulate_to,
    parse_public_blob,
    parse_secret_blob,
)
from .password import (
    DEFAULT_MEMORY_KIB,
    DEFAULT_PARALLELISM,
    DEFAULT_TIME_COST,
    open_with_password,
    seal_with_password,
)
from .signing import (
    SIG_SUITE_NAMES,
    SUITE_ED25519_MLDSA65,
    SUITE_ED25519_MLDSA87,
    HybridSigner,
    parse_verification_blob,
    signature_size,
    verification_blob_size,
    verify,
)

__all__ = [
    "AEAD_AES256_GCM",
    "AEAD_XCHACHA20_POLY1305",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_MEMORY_KIB",
    "DEFAULT_PARALLELISM",
    "DEFAULT_SUITE",
    "DEFAULT_TIME_COST",
    "DecryptionError",
    "ENVELOPE_MAGIC",
    "FAMILY_COMPOSITE_MAX",
    "FAMILY_XWING",
    "HybridKEM",
    "HybridSigner",
    "InvalidFormat",
    "InvalidSignature",
    "MsPqvError",
    "SIG_SUITE_NAMES",
    "SUITE_COMPOSITE1024_AES256GCM",
    "SUITE_COMPOSITE1024_XCHACHA20",
    "SUITE_ED25519_MLDSA65",
    "SUITE_ED25519_MLDSA87",
    "SUITE_NAMES",
    "SUITE_XWING_AES256GCM",
    "SUITE_XWING_XCHACHA20",
    "encapsulate_to",
    "envelope_info",
    "envelope_overhead",
    "open_chunks",
    "open_envelope",
    "open_with_password",
    "parse_public_blob",
    "parse_secret_blob",
    "parse_verification_blob",
    "seal",
    "seal_chunks",
    "seal_with_password",
    "signature_size",
    "verification_blob_size",
    "verify",
]

__version__ = "1.0.0"
