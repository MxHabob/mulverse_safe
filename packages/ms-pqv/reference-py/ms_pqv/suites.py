"""Normative wire magics, suite IDs, domain separation labels, and LocalPolicy.

Matches packages/ms-pqv/spec/MS_PQV_V1_SPEC.md Section 2 & Section 7.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import UnsupportedCapability

PROTOCOL_VERSION = 0x01

# ---------------------------------------------------------------------------
# Wire Magics (4-byte ASCII)
# ---------------------------------------------------------------------------

MAGIC_MQN1 = b"MQN1"  # Authenticated envelopes (KEM & Sym)
MAGIC_MQG1 = b"MQG1"  # Mandatory hybrid signatures
MAGIC_MQP1 = b"MQP1"  # Password / Vault key hierarchy
MAGIC_MQC1 = b"MQC1"  # Constant-memory streaming files
MAGIC_MQR1 = b"MQR1"  # Reserved capability ONLY — MUST reject
MAGIC_MQK1 = b"MQK1"  # Serialized hybrid KEM public key
MAGIC_MQD1 = b"MQD1"  # Serialized hybrid KEM secret key
MAGIC_MQV1 = b"MQV1"  # Serialized hybrid signature verification key
MAGIC_MQS1 = b"MQS1"  # Serialized hybrid signature signing key
MAGIC_MQH1 = b"MQH1"  # Constant-time Shamir GF(256) share record

# ---------------------------------------------------------------------------
# Suite IDs (u16 big-endian)
# ---------------------------------------------------------------------------

# MQN1-KEM
SUITE_MQN1_XWING_AES256GCM = 0x0101
SUITE_MQN1_XWING_XCHACHA20 = 0x0102
SUITE_MQN1_COMPOSITE1024_AES256GCM = 0x0103
SUITE_MQN1_COMPOSITE1024_XCHACHA20 = 0x0104

# MQN1-Sym
SUITE_MQN1_SYM_AES256GCM = 0x0201
SUITE_MQN1_SYM_XCHACHA20 = 0x0202

# MQG1 (Mandatory Hybrid Signatures)
SUITE_MQG1_ED25519_MLDSA65 = 0x0301
SUITE_MQG1_ED25519_MLDSA87 = 0x0302

# MQP1 (Password & Vault Key Hierarchy)
SUITE_MQP1_PORTABLE_AES256GCM = 0x0401
SUITE_MQP1_PORTABLE_XCHACHA20 = 0x0402
SUITE_MQP1_LOCAL_AES256GCM = 0x0403
SUITE_MQP1_LOCAL_XCHACHA20 = 0x0404
SUITE_MQP1_RECOVERY_AES256GCM = 0x0405
SUITE_MQP1_RECOVERY_XCHACHA20 = 0x0406

# MQC1 (Constant-Memory Streaming)
SUITE_MQC1_XWING_AES256GCM = 0x0501
SUITE_MQC1_XWING_XCHACHA20 = 0x0502
SUITE_MQC1_COMPOSITE1024_AES256GCM = 0x0503
SUITE_MQC1_COMPOSITE1024_XCHACHA20 = 0x0504
SUITE_MQC1_SYM_AES256GCM = 0x0505
SUITE_MQC1_SYM_XCHACHA20 = 0x0506

# Reserved Capability (MUST reject)
SUITE_MQR1_RESERVED = 0xFF01

ALL_KEM_ENVELOPE_SUITES = frozenset({
    SUITE_MQN1_XWING_AES256GCM,
    SUITE_MQN1_XWING_XCHACHA20,
    SUITE_MQN1_COMPOSITE1024_AES256GCM,
    SUITE_MQN1_COMPOSITE1024_XCHACHA20,
})

ALL_SYM_ENVELOPE_SUITES = frozenset({
    SUITE_MQN1_SYM_AES256GCM,
    SUITE_MQN1_SYM_XCHACHA20,
})

ALL_SIG_SUITES = frozenset({
    SUITE_MQG1_ED25519_MLDSA65,
    SUITE_MQG1_ED25519_MLDSA87,
})

ALL_MQP1_PORTABLE_SUITES = frozenset({
    SUITE_MQP1_PORTABLE_AES256GCM,
    SUITE_MQP1_PORTABLE_XCHACHA20,
})

ALL_MQP1_LOCAL_SUITES = frozenset({
    SUITE_MQP1_LOCAL_AES256GCM,
    SUITE_MQP1_LOCAL_XCHACHA20,
})

ALL_MQP1_RECOVERY_SUITES = frozenset({
    SUITE_MQP1_RECOVERY_AES256GCM,
    SUITE_MQP1_RECOVERY_XCHACHA20,
})

ALL_MQP1_SUITES = ALL_MQP1_PORTABLE_SUITES | ALL_MQP1_LOCAL_SUITES | ALL_MQP1_RECOVERY_SUITES

ALL_MQC1_KEM_SUITES = frozenset({
    SUITE_MQC1_XWING_AES256GCM,
    SUITE_MQC1_XWING_XCHACHA20,
    SUITE_MQC1_COMPOSITE1024_AES256GCM,
    SUITE_MQC1_COMPOSITE1024_XCHACHA20,
})

ALL_MQC1_SYM_SUITES = frozenset({
    SUITE_MQC1_SYM_AES256GCM,
    SUITE_MQC1_SYM_XCHACHA20,
})

ALL_MQC1_SUITES = ALL_MQC1_KEM_SUITES | ALL_MQC1_SYM_SUITES

SUITE_NAMES: dict[int, str] = {
    SUITE_MQN1_XWING_AES256GCM: "MQN1-KEM(X-Wing+AES-256-GCM)",
    SUITE_MQN1_XWING_XCHACHA20: "MQN1-KEM(X-Wing+XChaCha20-Poly1305)",
    SUITE_MQN1_COMPOSITE1024_AES256GCM: "MQN1-KEM(Composite-Max+AES-256-GCM)",
    SUITE_MQN1_COMPOSITE1024_XCHACHA20: "MQN1-KEM(Composite-Max+XChaCha20-Poly1305)",
    SUITE_MQN1_SYM_AES256GCM: "MQN1-Sym(AES-256-GCM)",
    SUITE_MQN1_SYM_XCHACHA20: "MQN1-Sym(XChaCha20-Poly1305)",
    SUITE_MQG1_ED25519_MLDSA65: "MQG1(Ed25519+ML-DSA-65)",
    SUITE_MQG1_ED25519_MLDSA87: "MQG1(Ed25519+ML-DSA-87)",
    SUITE_MQP1_PORTABLE_AES256GCM: "MQP1-Portable(Argon2id+AES-256-GCM)",
    SUITE_MQP1_PORTABLE_XCHACHA20: "MQP1-Portable(Argon2id+XChaCha20-Poly1305)",
    SUITE_MQP1_LOCAL_AES256GCM: "MQP1-DeviceLocal(OS-Pepper+AES-256-GCM)",
    SUITE_MQP1_LOCAL_XCHACHA20: "MQP1-DeviceLocal(OS-Pepper+XChaCha20-Poly1305)",
    SUITE_MQP1_RECOVERY_AES256GCM: "MQP1-Recovery(AES-256-GCM)",
    SUITE_MQP1_RECOVERY_XCHACHA20: "MQP1-Recovery(XChaCha20-Poly1305)",
    SUITE_MQC1_XWING_AES256GCM: "MQC1-KEM(X-Wing+AES-256-GCM)",
    SUITE_MQC1_XWING_XCHACHA20: "MQC1-KEM(X-Wing+XChaCha20-Poly1305)",
    SUITE_MQC1_COMPOSITE1024_AES256GCM: "MQC1-KEM(Composite-Max+AES-256-GCM)",
    SUITE_MQC1_COMPOSITE1024_XCHACHA20: "MQC1-KEM(Composite-Max+XChaCha20-Poly1305)",
    SUITE_MQC1_SYM_AES256GCM: "MQC1-Sym(AES-256-GCM)",
    SUITE_MQC1_SYM_XCHACHA20: "MQC1-Sym(XChaCha20-Poly1305)",
    SUITE_MQR1_RESERVED: "MQR1(Reserved-Unsupported)",
}

# ---------------------------------------------------------------------------
# Normative Domain Separation Labels (MS_PQV_V1_SPEC.md Section 2.3)
# ---------------------------------------------------------------------------

DOM_COMPOSITE_KEM = b"MS-PQV-v1|composite-kem|x25519+ml-kem-1024|sha3-256\x00"
DOM_RID = b"MS-PQV-v1|rid|"
DOM_KID = b"MS-PQV-v1|kid|"
DOM_SYM_KID = b"MS-PQV-v1|sym-kid|"

DOM_MQN1_KEM_KDF = b"MS-PQV-v1|mqn1-kem|kdf|"
DOM_MQN1_SYM_KDF = b"MS-PQV-v1|mqn1-sym|kdf|"
DOM_MQN1_COMMIT = b"MS-PQV-v1|mqn1|commit|"

DOM_MQG1_SIG = b"MS-PQV-v1|mqg1|sig\x00"
DOM_MQG1_MLDSA_CONTEXT = b"MS-PQV-v1|mqg1"

DOM_MQP1_PORTABLE_KDF = b"MS-PQV-v1|mqp1-portable|kdf|"
DOM_MQP1_LOCAL_KDF = b"MS-PQV-v1|mqp1-local|kdf|"
DOM_MQP1_RECOVERY_KDF = b"MS-PQV-v1|mqp1-recovery|kdf|"
DOM_MQP1_COMMIT = b"MS-PQV-v1|mqp1|commit|"
DOM_RECOVERY_CHECKSUM = b"MS-PQV-v1|recovery-checksum|"
DOM_ASK_CHECKSUM = b"MS-PQV-v1|ask-checksum|"

DOM_VAULT_ITEM_KEY = b"MS-PQV-v1|vault|item-key|"
DOM_VAULT_STREAM_KEY = b"MS-PQV-v1|vault|stream-key|"
DOM_VAULT_IDENTITY_SIG = b"MS-PQV-v1|vault|identity-sig|"
DOM_VAULT_USER_KEM = b"MS-PQV-v1|vault|user-kem|"

DOM_MQC1_MASTER = b"MS-PQV-v1|mqc1|master|"
DOM_MQC1_HDR_COMMIT = b"MS-PQV-v1|mqc1|hdr-commit|"
DOM_MQC1_CHUNK = b"MS-PQV-v1|mqc1|chunk|"
DOM_MQC1_AAD = b"MS-PQV-v1|mqc1|aad|"
DOM_MQC1_CHUNK_COMMIT = b"MS-PQV-v1|mqc1|chunk-commit|"
DOM_MQC1_CHAIN_INIT = b"MS-PQV-v1|mqc1|chain-init|"

DOM_SHAMIR_COMMIT = b"MS-PQV-v1|shamir-share-commit|"
DOM_SHARE_CHECKSUM = b"MS-PQV-v1|share-checksum|"

# ---------------------------------------------------------------------------
# Limits & LocalPolicy (Downgrade Protection)
# ---------------------------------------------------------------------------

MAX_MQN1_UNPADDED_PLAINTEXT = 16 * 1024 * 1024  # 16 MiB
OWASP_MIN_ARGON2_MEMORY_KIB = 19_456            # 19 MiB
DEFAULT_MAX_ARGON2_MEMORY_KIB = 524_288         # 512 MiB
PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB = 1_048_576  # 1 GiB


def reject_if_reserved(magic: bytes, suite_id: int | None = None) -> None:
    """Reject the reserved MQR1 capability unconditionally in MS-PQV v1.0."""
    if magic == MAGIC_MQR1 or suite_id == SUITE_MQR1_RESERVED:
        raise UnsupportedCapability(
            "MQR1 (0xFF01) is a reserved capability and unsupported in MS-PQV v1.0"
        )


@dataclass(frozen=True)
class LocalPolicy:
    """Local verifier/opener downgrade-protection policy (Section 7)."""

    allowed_kem_suites: frozenset[int] = ALL_KEM_ENVELOPE_SUITES
    allowed_sym_suites: frozenset[int] = ALL_SYM_ENVELOPE_SUITES
    allowed_sig_suites: frozenset[int] = ALL_SIG_SUITES
    allowed_mqp1_suites: frozenset[int] = ALL_MQP1_SUITES
    allowed_mqc1_suites: frozenset[int] = ALL_MQC1_SUITES
    require_bucket_padding: bool = False
    require_account_secret_key: bool = False
    min_argon2_memory_kib: int = OWASP_MIN_ARGON2_MEMORY_KIB
    max_argon2_memory_kib: int = DEFAULT_MAX_ARGON2_MEMORY_KIB
    max_mqn1_unpadded_len: int = MAX_MQN1_UNPADDED_PLAINTEXT

    @classmethod
    def standard(cls) -> "LocalPolicy":
        return cls()

    @classmethod
    def high_assurance(cls) -> "LocalPolicy":
        return cls(
            allowed_kem_suites=frozenset({
                SUITE_MQN1_COMPOSITE1024_AES256GCM,
                SUITE_MQN1_COMPOSITE1024_XCHACHA20,
            }),
            allowed_sig_suites=frozenset({SUITE_MQG1_ED25519_MLDSA87}),
            allowed_mqc1_suites=frozenset({
                SUITE_MQC1_COMPOSITE1024_AES256GCM,
                SUITE_MQC1_COMPOSITE1024_XCHACHA20,
                SUITE_MQC1_SYM_AES256GCM,
                SUITE_MQC1_SYM_XCHACHA20,
            }),
            min_argon2_memory_kib=65_536,
        )

    @classmethod
    def mulverse_vault(cls) -> "LocalPolicy":
        return cls(
            require_bucket_padding=True,
            require_account_secret_key=True,
            min_argon2_memory_kib=OWASP_MIN_ARGON2_MEMORY_KIB,
            max_argon2_memory_kib=DEFAULT_MAX_ARGON2_MEMORY_KIB,
        )


DEFAULT_POLICY = LocalPolicy.standard()
