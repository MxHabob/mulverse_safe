#![forbid(unsafe_code)]

//! Normative wire magics, suite IDs, domain separation strings, and [`LocalPolicy`].
//!
//! Matches `packages/ms-pqv/spec/MS_PQV_V1_SPEC.md` Section 2 & Section 7.

use crate::error::{Error, Result};

pub const PROTOCOL_VERSION: u8 = 0x01;

// ---------------------------------------------------------------------------
// Wire Magics (4-byte ASCII)
// ---------------------------------------------------------------------------

pub const MAGIC_MQN1: [u8; 4] = *b"MQN1";
pub const MAGIC_MQG1: [u8; 4] = *b"MQG1";
pub const MAGIC_MQP1: [u8; 4] = *b"MQP1";
pub const MAGIC_MQC1: [u8; 4] = *b"MQC1";
pub const MAGIC_MQR1: [u8; 4] = *b"MQR1";
pub const MAGIC_MQK1: [u8; 4] = *b"MQK1";
pub const MAGIC_MQD1: [u8; 4] = *b"MQD1";
pub const MAGIC_MQV1: [u8; 4] = *b"MQV1";
pub const MAGIC_MQS1: [u8; 4] = *b"MQS1";
pub const MAGIC_MQH1: [u8; 4] = *b"MQH1";

// ---------------------------------------------------------------------------
// Suite IDs (u16 big-endian)
// ---------------------------------------------------------------------------

// MQN1-KEM
pub const SUITE_MQN1_XWING_AES256GCM: u16 = 0x0101;
pub const SUITE_MQN1_XWING_XCHACHA20: u16 = 0x0102;
pub const SUITE_MQN1_COMPOSITE1024_AES256GCM: u16 = 0x0103;
pub const SUITE_MQN1_COMPOSITE1024_XCHACHA20: u16 = 0x0104;

// MQN1-Sym
pub const SUITE_MQN1_SYM_AES256GCM: u16 = 0x0201;
pub const SUITE_MQN1_SYM_XCHACHA20: u16 = 0x0202;

// MQG1 (Mandatory Hybrid Signatures)
pub const SUITE_MQG1_ED25519_MLDSA65: u16 = 0x0301;
pub const SUITE_MQG1_ED25519_MLDSA87: u16 = 0x0302;

// MQP1 (Password & Vault Key Hierarchy)
pub const SUITE_MQP1_PORTABLE_AES256GCM: u16 = 0x0401;
pub const SUITE_MQP1_PORTABLE_XCHACHA20: u16 = 0x0402;
pub const SUITE_MQP1_LOCAL_AES256GCM: u16 = 0x0403;
pub const SUITE_MQP1_LOCAL_XCHACHA20: u16 = 0x0404;
pub const SUITE_MQP1_RECOVERY_AES256GCM: u16 = 0x0405;
pub const SUITE_MQP1_RECOVERY_XCHACHA20: u16 = 0x0406;

// MQC1 (Constant-Memory Streaming)
pub const SUITE_MQC1_XWING_AES256GCM: u16 = 0x0501;
pub const SUITE_MQC1_XWING_XCHACHA20: u16 = 0x0502;
pub const SUITE_MQC1_COMPOSITE1024_AES256GCM: u16 = 0x0503;
pub const SUITE_MQC1_COMPOSITE1024_XCHACHA20: u16 = 0x0504;
pub const SUITE_MQC1_SYM_AES256GCM: u16 = 0x0505;
pub const SUITE_MQC1_SYM_XCHACHA20: u16 = 0x0506;

// Reserved Capability (MUST reject unconditionally)
pub const SUITE_MQR1_RESERVED: u16 = 0xFF01;

// ---------------------------------------------------------------------------
// Normative Domain Separation Labels (MS_PQV_V1_SPEC.md Section 2.3)
// ---------------------------------------------------------------------------

pub const XWING_LABEL: &[u8; 6] = b"\\.//^\\";
pub const DOM_COMPOSITE_KEM: &[u8] = b"MS-PQV-v1|composite-kem|x25519+ml-kem-1024|sha3-256\x00";
pub const DOM_RID: &[u8] = b"MS-PQV-v1|rid|";
pub const DOM_KID: &[u8] = b"MS-PQV-v1|kid|";
pub const DOM_SYM_KID: &[u8] = b"MS-PQV-v1|sym-kid|";

pub const DOM_MQN1_KEM_KDF: &[u8] = b"MS-PQV-v1|mqn1-kem|kdf|";
pub const DOM_MQN1_SYM_KDF: &[u8] = b"MS-PQV-v1|mqn1-sym|kdf|";
pub const DOM_MQN1_COMMIT: &[u8] = b"MS-PQV-v1|mqn1|commit|";

pub const DOM_MQG1_SIG: &[u8] = b"MS-PQV-v1|mqg1|sig\x00";
pub const DOM_MQG1_MLDSA_CONTEXT: &[u8] = b"MS-PQV-v1|mqg1";

pub const DOM_MQP1_PORTABLE_KDF: &[u8] = b"MS-PQV-v1|mqp1-portable|kdf|";
pub const DOM_MQP1_LOCAL_KDF: &[u8] = b"MS-PQV-v1|mqp1-local|kdf|";
pub const DOM_MQP1_RECOVERY_KDF: &[u8] = b"MS-PQV-v1|mqp1-recovery|kdf|";
pub const DOM_MQP1_COMMIT: &[u8] = b"MS-PQV-v1|mqp1|commit|";
pub const DOM_RECOVERY_CHECKSUM: &[u8] = b"MS-PQV-v1|recovery-checksum|";
pub const DOM_ASK_CHECKSUM: &[u8] = b"MS-PQV-v1|ask-checksum|";

pub const DOM_VAULT_ITEM_KEY: &[u8] = b"MS-PQV-v1|vault|item-key|";
pub const DOM_VAULT_STREAM_KEY: &[u8] = b"MS-PQV-v1|vault|stream-key|";
pub const DOM_VAULT_IDENTITY_SIG: &[u8] = b"MS-PQV-v1|vault|identity-sig|";
pub const DOM_VAULT_USER_KEM: &[u8] = b"MS-PQV-v1|vault|user-kem|";

pub const DOM_MQC1_MASTER: &[u8] = b"MS-PQV-v1|mqc1|master|";
pub const DOM_MQC1_HDR_COMMIT: &[u8] = b"MS-PQV-v1|mqc1|hdr-commit|";
pub const DOM_MQC1_CHUNK: &[u8] = b"MS-PQV-v1|mqc1|chunk|";
pub const DOM_MQC1_AAD: &[u8] = b"MS-PQV-v1|mqc1|aad|";
pub const DOM_MQC1_CHUNK_COMMIT: &[u8] = b"MS-PQV-v1|mqc1|chunk-commit|";
pub const DOM_MQC1_CHAIN_INIT: &[u8] = b"MS-PQV-v1|mqc1|chain-init|";

pub const DOM_SHAMIR_COMMIT: &[u8] = b"MS-PQV-v1|shamir-share-commit|";
pub const DOM_SHARE_CHECKSUM: &[u8] = b"MS-PQV-v1|share-checksum|";

// ---------------------------------------------------------------------------
// Normative Limits
// ---------------------------------------------------------------------------

pub const MAX_MQN1_UNPADDED_PLAINTEXT: usize = 16 * 1024 * 1024; // 16 MiB
pub const OWASP_MIN_ARGON2_MEMORY_KIB: u32 = 19_456; // 19 MiB
pub const DEFAULT_MAX_ARGON2_MEMORY_KIB: u32 = 524_288; // 512 MiB
pub const PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB

/// Unconditionally reject reserved capability `MQR1` (`0xFF01`).
#[inline]
pub fn reject_if_reserved(magic: &[u8], suite_id: Option<u16>) -> Result<()> {
    if magic.len() >= 4 && magic[..4] == MAGIC_MQR1 {
        return Err(Error::UnsupportedCapability);
    }
    if suite_id == Some(SUITE_MQR1_RESERVED) {
        return Err(Error::UnsupportedCapability);
    }
    Ok(())
}

/// Bitflag policy for allowed KEM / Symmetric / Signature / Streaming suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPolicy {
    pub allow_xwing_kem: bool,
    pub allow_composite_max_kem: bool,
    pub allow_aes256_gcm: bool,
    pub allow_xchacha20_poly1305: bool,
    pub allow_sig_mldsa65: bool,
    pub allow_sig_mldsa87: bool,
    pub require_bucket_padding: bool,
    pub require_account_secret_key: bool,
    pub min_argon2_memory_kib: u32,
    pub max_argon2_memory_kib: u32,
    pub max_mqn1_unpadded_len: usize,
}

impl Default for LocalPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl LocalPolicy {
    /// Standard general-purpose `MS-PQV v1` policy.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            allow_xwing_kem: true,
            allow_composite_max_kem: true,
            allow_aes256_gcm: true,
            allow_xchacha20_poly1305: true,
            allow_sig_mldsa65: true,
            allow_sig_mldsa87: true,
            require_bucket_padding: false,
            require_account_secret_key: false,
            min_argon2_memory_kib: OWASP_MIN_ARGON2_MEMORY_KIB,
            max_argon2_memory_kib: DEFAULT_MAX_ARGON2_MEMORY_KIB,
            max_mqn1_unpadded_len: MAX_MQN1_UNPADDED_PLAINTEXT,
        }
    }

    /// High-assurance profile: mandates `Composite-Max` KEM, `ML-DSA-87`, and `>= 64 MiB` Argon2id.
    #[must_use]
    pub const fn high_assurance() -> Self {
        Self {
            allow_xwing_kem: false,
            allow_composite_max_kem: true,
            allow_aes256_gcm: true,
            allow_xchacha20_poly1305: true,
            allow_sig_mldsa65: false,
            allow_sig_mldsa87: true,
            require_bucket_padding: false,
            require_account_secret_key: false,
            min_argon2_memory_kib: 65_536,
            max_argon2_memory_kib: DEFAULT_MAX_ARGON2_MEMORY_KIB,
            max_mqn1_unpadded_len: MAX_MQN1_UNPADDED_PLAINTEXT,
        }
    }

    /// Mulverse Safe Vault profile: mandates Canonical Bucket Padding and 256-bit `Account Secret Key`.
    #[must_use]
    pub const fn mulverse_vault() -> Self {
        Self {
            allow_xwing_kem: true,
            allow_composite_max_kem: true,
            allow_aes256_gcm: true,
            allow_xchacha20_poly1305: true,
            allow_sig_mldsa65: true,
            allow_sig_mldsa87: true,
            require_bucket_padding: true,
            require_account_secret_key: true,
            min_argon2_memory_kib: OWASP_MIN_ARGON2_MEMORY_KIB,
            max_argon2_memory_kib: DEFAULT_MAX_ARGON2_MEMORY_KIB,
            max_mqn1_unpadded_len: MAX_MQN1_UNPADDED_PLAINTEXT,
        }
    }

    pub(crate) fn check_mqn1_kem_suite(&self, suite_id: u16) -> Result<()> {
        let ok = match suite_id {
            SUITE_MQN1_XWING_AES256GCM => self.allow_xwing_kem && self.allow_aes256_gcm,
            SUITE_MQN1_XWING_XCHACHA20 => self.allow_xwing_kem && self.allow_xchacha20_poly1305,
            SUITE_MQN1_COMPOSITE1024_AES256GCM => {
                self.allow_composite_max_kem && self.allow_aes256_gcm
            }
            SUITE_MQN1_COMPOSITE1024_XCHACHA20 => {
                self.allow_composite_max_kem && self.allow_xchacha20_poly1305
            }
            _ => return Err(Error::DecryptionFailed),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::PolicyViolation(
                "MQN1-KEM suite disallowed by LocalPolicy",
            ))
        }
    }

    pub(crate) fn check_mqn1_sym_suite(&self, suite_id: u16) -> Result<()> {
        let ok = match suite_id {
            SUITE_MQN1_SYM_AES256GCM => self.allow_aes256_gcm,
            SUITE_MQN1_SYM_XCHACHA20 => self.allow_xchacha20_poly1305,
            _ => return Err(Error::DecryptionFailed),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::PolicyViolation(
                "MQN1-Sym suite disallowed by LocalPolicy",
            ))
        }
    }

    pub(crate) fn check_mqg1_suite(&self, suite_id: u16) -> Result<()> {
        let ok = match suite_id {
            SUITE_MQG1_ED25519_MLDSA65 => self.allow_sig_mldsa65,
            SUITE_MQG1_ED25519_MLDSA87 => self.allow_sig_mldsa87,
            _ => return Err(Error::InvalidSignature),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::PolicyViolation(
                "MQG1 signature suite disallowed by LocalPolicy",
            ))
        }
    }

    pub(crate) fn check_mqp1_suite(&self, suite_id: u16) -> Result<()> {
        let ok = match suite_id {
            SUITE_MQP1_PORTABLE_AES256GCM
            | SUITE_MQP1_LOCAL_AES256GCM
            | SUITE_MQP1_RECOVERY_AES256GCM => self.allow_aes256_gcm,
            SUITE_MQP1_PORTABLE_XCHACHA20
            | SUITE_MQP1_LOCAL_XCHACHA20
            | SUITE_MQP1_RECOVERY_XCHACHA20 => self.allow_xchacha20_poly1305,
            _ => return Err(Error::DecryptionFailed),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::PolicyViolation(
                "MQP1 suite disallowed by LocalPolicy",
            ))
        }
    }

    pub(crate) fn check_mqc1_suite(&self, suite_id: u16) -> Result<()> {
        let ok = match suite_id {
            SUITE_MQC1_XWING_AES256GCM => self.allow_xwing_kem && self.allow_aes256_gcm,
            SUITE_MQC1_XWING_XCHACHA20 => self.allow_xwing_kem && self.allow_xchacha20_poly1305,
            SUITE_MQC1_COMPOSITE1024_AES256GCM => {
                self.allow_composite_max_kem && self.allow_aes256_gcm
            }
            SUITE_MQC1_COMPOSITE1024_XCHACHA20 => {
                self.allow_composite_max_kem && self.allow_xchacha20_poly1305
            }
            SUITE_MQC1_SYM_AES256GCM => self.allow_aes256_gcm,
            SUITE_MQC1_SYM_XCHACHA20 => self.allow_xchacha20_poly1305,
            _ => return Err(Error::DecryptionFailed),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::PolicyViolation(
                "MQC1 suite disallowed by LocalPolicy",
            ))
        }
    }
}
