#![forbid(unsafe_code)]

//! 2-of-3 Digital Legacy (`LegacyPolicyManifest`, `MQG1` signed commitments, and
//! strict **Zero-Plaintext-Share-on-Server** enforcement).

use ms_pqv::{HybridSigner, LocalPolicy, SignOptions, VerifyContext, kdf, shamir, suites, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const DOMAIN_LEGACY_MANIFEST: &str = "legacy.policy.manifest";
const MANIFEST_MAGIC: &[u8; 4] = b"MSLM";
const MANIFEST_VERSION: u8 = 0x01;

#[derive(Debug, Error)]
pub enum LegacyCryptoError {
    #[error(
        "forbidden legacy mode: single_digital (server-held plaintext share) is permanently prohibited"
    )]
    ForbiddenServerPlaintextMode,
    #[error("server refused plaintext Shamir share material (zero-knowledge violation)")]
    PlaintextShareRejected,
    #[error("invalid legacy policy manifest: {0}")]
    InvalidManifest(&'static str),
    #[error("legacy manifest signature invalid: {0}")]
    InvalidSignature(String),
    #[error("share commitment mismatch (possible server share substitution attack)")]
    ShareCommitmentMismatch,
    #[error("insufficient MQH1 shares: provided {provided}, required {required}")]
    InsufficientShares { provided: usize, required: usize },
    #[error("duplicate MQH1 share index {index}")]
    DuplicateShareIndex { index: u8 },
}

/// Allowed Digital Legacy distribution modes (ZERO plaintext shares on server).
pub fn validate_legacy_mode(mode: &str) -> Result<(), LegacyCryptoError> {
    match mode {
        "single_paper" | "dual_heir" | "heir_kem_2of3" => Ok(()),
        "single_digital" => Err(LegacyCryptoError::ForbiddenServerPlaintextMode),
        _ => Err(LegacyCryptoError::InvalidManifest(
            "unsupported legacy mode",
        )),
    }
}

/// Server-side zero-knowledge guard: unconditionally rejects any plaintext Shamir
/// share (`MQH1`, printable `MSPQV-SH1-...`, or legacy weak `MVL1-...`) from ever
/// being accepted or persisted on Mulverse Safe servers.
///
/// Only `MQN1-KEM` envelopes encrypted to a specific heir's `MQK1` public key (or
/// `None` when shares are distributed directly/offline) may ever touch the server.
pub fn reject_plaintext_share_on_server(
    mode: &str,
    share_c_ciphertext: Option<&str>,
) -> Result<(), LegacyCryptoError> {
    validate_legacy_mode(mode)?;

    if let Some(raw) = share_c_ciphertext {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("MVL1-")
            || upper.starts_with("MSPQV-SH1-")
            || upper.starts_with("MSPQVSH1")
            || trimmed.starts_with("MQH1")
            || upper.starts_with("4D514831")
        // hex("MQH1")
        {
            return Err(LegacyCryptoError::PlaintextShareRejected);
        }
        // If base64/hex decoded starts with MQH1, reject too!
        if let Ok(decoded_hex) = hex::decode(trimmed) {
            if decoded_hex.len() >= 4 && decoded_hex[..4] == suites::MAGIC_MQH1 {
                return Err(LegacyCryptoError::PlaintextShareRejected);
            }
            // Server MAY only accept a structurally valid MQN1-KEM envelope (never raw shares or MQN1-Sym)
            match ms_pqv::inspect_envelope(&decoded_hex) {
                Ok(info) if info.mode == ms_pqv::EnvelopeMode::Kem => {}
                _ => return Err(LegacyCryptoError::PlaintextShareRejected),
            }
        } else {
            // Non-MQN1 opaque strings in share_c_ciphertext are rejected to prevent
            // accidental plaintext or base64 share uploads.
            return Err(LegacyCryptoError::PlaintextShareRejected);
        }
    }
    Ok(())
}

/// Canonical 2-of-3 Digital Legacy Policy Manifest signed by the vault owner (`MQG1`).
///
/// Commits to all 3 `MQH1` share hashes (`share_commitments`) so a compromised server
/// CANNOT substitute a forged share during recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyPolicyManifest {
    pub plan_id: Uuid,
    pub org_id: Uuid,
    pub owner_user_id: Uuid,
    pub threshold: u8,
    pub total_shares: u8,
    pub policy_version: u32,
    pub silence_days: u16,
    pub grace_hours: u16,
    pub revoked: bool,
    /// Domain-separated 32-byte `share_commitment(mqh1_share)` for shares 1, 2, 3.
    pub share_commitments: [[u8; 32]; 3],
    /// Optional 8-byte `MQK1` recipient IDs (`rid`) for designated heirs.
    pub heir_rids: Vec<[u8; 8]>,
}

impl LegacyPolicyManifest {
    pub fn validate(&self) -> Result<(), LegacyCryptoError> {
        if self.threshold != 2 || self.total_shares != 3 {
            return Err(LegacyCryptoError::InvalidManifest(
                "Digital Legacy enforces 2-of-3 Shamir threshold",
            ));
        }
        if self.policy_version == 0 {
            return Err(LegacyCryptoError::InvalidManifest(
                "policy_version must be >= 1",
            ));
        }
        if self.heir_rids.len() > 8 {
            return Err(LegacyCryptoError::InvalidManifest("too many heir_rids"));
        }
        Ok(())
    }

    /// Canonical binary serialization signed under `MQG1`.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, LegacyCryptoError> {
        self.validate()?;
        let mut out = Vec::with_capacity(160 + self.heir_rids.len() * 8);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.push(MANIFEST_VERSION);
        out.extend_from_slice(self.plan_id.as_bytes());
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.owner_user_id.as_bytes());
        out.push(self.threshold);
        out.push(self.total_shares);
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&self.silence_days.to_be_bytes());
        out.extend_from_slice(&self.grace_hours.to_be_bytes());
        out.push(u8::from(self.revoked));
        for commit in &self.share_commitments {
            out.extend_from_slice(commit);
        }
        out.push(u8::try_from(self.heir_rids.len()).expect("<= 8"));
        for rid in &self.heir_rids {
            out.extend_from_slice(rid);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLegacyManifest {
    pub manifest: LegacyPolicyManifest,
    pub mqg1_signature_hex: String,
}

/// Sign a [`LegacyPolicyManifest`] with the vault owner's `MQG1` identity signer.
pub fn sign_legacy_manifest(
    signer: &HybridSigner,
    manifest: LegacyPolicyManifest,
) -> Result<SignedLegacyManifest, LegacyCryptoError> {
    let payload = manifest.to_canonical_bytes()?;
    let opts = SignOptions {
        domain_purpose: DOMAIN_LEGACY_MANIFEST,
        not_before: None,
        expires_at: None,
        nonce: None,
        counter: Some(u64::from(manifest.policy_version)),
    };
    let sig = signer
        .sign(&payload, &opts)
        .map_err(|e| LegacyCryptoError::InvalidSignature(e.to_string()))?;
    Ok(SignedLegacyManifest {
        manifest,
        mqg1_signature_hex: hex::encode(sig),
    })
}

/// Verify only the owner-signed [`SignedLegacyManifest`] (no share material needed).
pub fn verify_legacy_manifest(
    owner_identity_mqv1: &[u8],
    signed: &SignedLegacyManifest,
    min_policy_version: u32,
    policy: &LocalPolicy,
) -> Result<(), LegacyCryptoError> {
    if signed.manifest.revoked {
        return Err(LegacyCryptoError::InvalidManifest("legacy plan is revoked"));
    }
    if signed.manifest.policy_version < min_policy_version {
        return Err(LegacyCryptoError::InvalidManifest(
            "policy_version is below minimum",
        ));
    }
    let payload = signed.manifest.to_canonical_bytes()?;
    let sig_bytes = hex::decode(&signed.mqg1_signature_hex)
        .map_err(|_| LegacyCryptoError::InvalidSignature("invalid hex".to_owned()))?;
    let ctx = VerifyContext {
        expected_domain: DOMAIN_LEGACY_MANIFEST,
        now_unix: None,
        max_clock_skew_secs: 0,
        require_time_bounds: false,
        allow_unchecked_time_bounds: false,
        expected_nonce: None,
        min_counter: Some(u64::from(min_policy_version)),
    };
    let meta = verify(owner_identity_mqv1, &sig_bytes, &payload, &ctx, policy)
        .map_err(|e| LegacyCryptoError::InvalidSignature(e.to_string()))?;
    if meta.counter != Some(u64::from(signed.manifest.policy_version)) {
        return Err(LegacyCryptoError::InvalidSignature(
            "MQG1 counter does not match manifest policy_version".to_owned(),
        ));
    }
    Ok(())
}

/// Verify a [`SignedLegacyManifest`] AND verify that each presented `MQH1` share
/// matches its committed digest in the signed manifest (prevents share substitution).
pub fn verify_legacy_manifest_and_shares(
    owner_identity_mqv1: &[u8],
    signed: &SignedLegacyManifest,
    candidate_mqh1_shares: &[&[u8]],
    min_policy_version: u32,
    policy: &LocalPolicy,
) -> Result<(), LegacyCryptoError> {
    verify_legacy_manifest(owner_identity_mqv1, signed, min_policy_version, policy)?;

    let threshold = usize::from(signed.manifest.threshold);
    let total_shares = usize::from(signed.manifest.total_shares);
    if candidate_mqh1_shares.len() < threshold {
        return Err(LegacyCryptoError::InsufficientShares {
            provided: candidate_mqh1_shares.len(),
            required: threshold,
        });
    }
    if candidate_mqh1_shares.len() > total_shares {
        return Err(LegacyCryptoError::InvalidManifest(
            "too many MQH1 candidate shares",
        ));
    }

    let mut seen_indices = [false; 3];
    for share_blob in candidate_mqh1_shares {
        let parsed = shamir::ShamirShare::decode(share_blob)
            .map_err(|_| LegacyCryptoError::ShareCommitmentMismatch)?;
        let idx = usize::from(parsed.share_index);
        if !(1..=total_shares).contains(&idx) {
            return Err(LegacyCryptoError::ShareCommitmentMismatch);
        }
        if seen_indices[idx - 1] {
            return Err(LegacyCryptoError::DuplicateShareIndex {
                index: parsed.share_index,
            });
        }
        seen_indices[idx - 1] = true;
        let actual_commit = shamir::share_commitment(share_blob)
            .map_err(|_| LegacyCryptoError::ShareCommitmentMismatch)?;
        if !kdf::ct_eq(&actual_commit, &signed.manifest.share_commitments[idx - 1]) {
            return Err(LegacyCryptoError::ShareCommitmentMismatch);
        }
    }
    Ok(())
}
