#![forbid(unsafe_code)]

//! Domain-specific `MQG1` signing & verification adapters for Mulverse Safe:
//! - Mobile protection rule bundles (`mobile.rules.bundle`) — dedicated key, ZERO `JWT_SECRET` reuse!
//! - Endpoint agent device policies (`agent.device.policy`) — hybrid `MQG1` + persistent monotonic version anchor.
//! - License entitlements (`license.entitlement`) — hybrid `MQG1` verification.

use std::path::{Path, PathBuf};

use ms_pqv::{HybridSigner, LocalPolicy, SignOptions, VerifyContext, suites, verify};
use thiserror::Error;
use zeroize::Zeroizing;

pub const DOMAIN_MOBILE_RULES: &str = "mobile.rules.bundle";
pub const DOMAIN_AGENT_POLICY: &str = "agent.device.policy";
pub const DOMAIN_LICENSE_ENTITLEMENT: &str = "license.entitlement";

#[derive(Debug, Error)]
pub enum DomainSigningError {
    #[error("invalid signing key material: {0}")]
    InvalidKey(String),
    #[error("signing failed: {0}")]
    SignFailed(String),
    #[error("verification failed: {0}")]
    VerifyFailed(String),
    #[error("monotonic version anchor I/O error: {0}")]
    AnchorIo(#[from] std::io::Error),
}

// ---------------------------------------------------------------------------
// 1. Mobile Rules Bundle (`mobile.rules.bundle`) — Dedicated Key Management
// ---------------------------------------------------------------------------

/// Load a dedicated `MQS1` hybrid signing key for mobile rule bundles.
///
/// Order of resolution (NEVER derives from `JWT_SECRET`!):
/// 1. Explicit hex-encoded `MQS1` blob from `SAFE_MOBILE_RULES_SIGNING_KEY_HEX` env var.
/// 2. Persisted `0600` file `mobile-rules-signing.mqs1` inside `data_dir` (created once on first boot).
/// 3. Ephemeral CSPRNG `MQS1` key if `data_dir` is `None` (in-memory tests only).
pub fn load_or_create_mobile_rules_signer(
    data_dir: Option<&Path>,
) -> Result<HybridSigner, DomainSigningError> {
    if let Ok(hex_key) = std::env::var("SAFE_MOBILE_RULES_SIGNING_KEY_HEX") {
        let trimmed = hex_key.trim();
        if !trimmed.is_empty() {
            let raw = Zeroizing::new(
                hex::decode(trimmed)
                    .map_err(|e| DomainSigningError::InvalidKey(format!("bad hex MQS1: {e}")))?,
            );
            return HybridSigner::from_signing_blob(&raw)
                .map_err(|e| DomainSigningError::InvalidKey(e.to_string()));
        }
    }

    if let Some(dir) = data_dir {
        let key_path = dir.join("mobile-rules-signing.mqs1");
        if key_path.exists() {
            let raw = Zeroizing::new(std::fs::read(&key_path)?);
            return HybridSigner::from_signing_blob(&raw)
                .map_err(|e| DomainSigningError::InvalidKey(e.to_string()));
        }
        std::fs::create_dir_all(dir)?;
        let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65)
            .map_err(|e| DomainSigningError::SignFailed(e.to_string()))?;
        let blob = signer.signing_blob();
        write_private_file(&key_path, &blob)?;
        return Ok(signer);
    }

    HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65)
        .map_err(|e| DomainSigningError::SignFailed(e.to_string()))
}

/// Sign a canonical mobile protection rules payload under `MQG1` (`mobile.rules.bundle`).
pub fn sign_mobile_rules_bundle(
    signer: &HybridSigner,
    rules_payload: &[u8],
    bundle_counter: u64,
    not_before: Option<u64>,
    expires_at: Option<u64>,
) -> Result<Vec<u8>, DomainSigningError> {
    let opts = SignOptions {
        domain_purpose: DOMAIN_MOBILE_RULES,
        not_before,
        expires_at,
        nonce: None,
        counter: Some(bundle_counter),
    };
    signer
        .sign(rules_payload, &opts)
        .map_err(|e| DomainSigningError::SignFailed(e.to_string()))
}

/// Verify a signed mobile protection rules bundle (`MQG1`).
///
/// Time bounds are mandatory on this trust boundary: callers must supply the
/// current Unix time and signed bundles must carry `not_before`/`expires_at`.
pub fn verify_mobile_rules_bundle(
    mqv1_blob: &[u8],
    mqg1_sig: &[u8],
    rules_payload: &[u8],
    now_unix: u64,
    min_counter: Option<u64>,
    policy: &LocalPolicy,
) -> Result<ms_pqv::VerifiedMetadata, DomainSigningError> {
    let ctx = VerifyContext {
        expected_domain: DOMAIN_MOBILE_RULES,
        now_unix: Some(now_unix),
        max_clock_skew_secs: 60,
        require_time_bounds: true,
        allow_unchecked_time_bounds: false,
        expected_nonce: None,
        min_counter,
    };
    verify(mqv1_blob, mqg1_sig, rules_payload, &ctx, policy)
        .map_err(|e| DomainSigningError::VerifyFailed(e.to_string()))
}

// ---------------------------------------------------------------------------
// 2. Agent Device Policy (`agent.device.policy`) + Persistent Version Anchor
// ---------------------------------------------------------------------------

/// Sign an endpoint agent device policy under mandatory hybrid `MQG1`.
pub fn sign_agent_policy(
    signer: &HybridSigner,
    policy_bytes: &[u8],
    policy_version: u32,
    nonce: [u8; 16],
    issued_at_unix: u64,
    max_ttl_secs: u64,
) -> Result<Vec<u8>, DomainSigningError> {
    let opts = SignOptions {
        domain_purpose: DOMAIN_AGENT_POLICY,
        not_before: Some(issued_at_unix),
        expires_at: Some(issued_at_unix.saturating_add(max_ttl_secs.max(1))),
        nonce: Some(nonce),
        counter: Some(u64::from(policy_version)),
    };
    signer
        .sign(policy_bytes, &opts)
        .map_err(|e| DomainSigningError::SignFailed(e.to_string()))
}

/// Verify an endpoint agent device policy under mandatory hybrid `MQG1`.
#[allow(clippy::too_many_arguments)]
pub fn verify_agent_policy(
    mqv1_blob: &[u8],
    mqg1_sig: &[u8],
    policy_bytes: &[u8],
    expected_nonce: [u8; 16],
    min_policy_version: u32,
    now_unix: u64,
    max_clock_skew_secs: u64,
    policy: &LocalPolicy,
) -> Result<ms_pqv::VerifiedMetadata, DomainSigningError> {
    let ctx = VerifyContext {
        expected_domain: DOMAIN_AGENT_POLICY,
        now_unix: Some(now_unix),
        max_clock_skew_secs,
        require_time_bounds: true,
        allow_unchecked_time_bounds: false,
        expected_nonce: Some(expected_nonce),
        min_counter: Some(u64::from(min_policy_version)),
    };
    verify(mqv1_blob, mqg1_sig, policy_bytes, &ctx, policy)
        .map_err(|e| DomainSigningError::VerifyFailed(e.to_string()))
}

/// Persistent monotonic policy version anchor on disk (survives agent restarts!).
///
/// Atomic write (`tmp` + `sync_all` + `rename`) prevents power-loss corruption
/// and prevents an attacker from rolling `minimum_version` backward across restarts.
#[derive(Debug, Clone)]
pub struct PersistentVersionAnchor {
    path: PathBuf,
}

impl PersistentVersionAnchor {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Read persisted monotonic minimum version (returns `floor` if not yet initialized).
    pub fn load_or(&self, floor: u32) -> Result<u32, DomainSigningError> {
        if !self.path.exists() {
            return Ok(floor);
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let stored: u32 = raw.trim().parse().map_err(|_| {
            DomainSigningError::InvalidKey("corrupted monotonic version anchor file".to_owned())
        })?;
        Ok(stored.max(floor))
    }

    /// Advance and fsync the monotonic minimum version (never regresses!).
    pub fn advance(&self, version: u32) -> Result<u32, DomainSigningError> {
        let current = self.load_or(0)?;
        let next = current.max(version);
        if next > current || !self.path.exists() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = self.path.with_extension("anchor.tmp");
            write_private_file(&tmp, format!("{next}\n").as_bytes())?;
            std::fs::rename(&tmp, &self.path)?;
        }
        Ok(next)
    }
}

// ---------------------------------------------------------------------------
// 3. Hybrid License Entitlement (`license.entitlement`)
// ---------------------------------------------------------------------------

/// Verify an `MQG1` hybrid-signed license entitlement payload.
pub fn verify_hybrid_license_entitlement(
    mqv1_blob: &[u8],
    mqg1_sig: &[u8],
    canonical_payload: &[u8],
    now_unix: u64,
    policy: &LocalPolicy,
) -> Result<ms_pqv::VerifiedMetadata, DomainSigningError> {
    let ctx = VerifyContext {
        expected_domain: DOMAIN_LICENSE_ENTITLEMENT,
        now_unix: Some(now_unix),
        max_clock_skew_secs: 300,
        require_time_bounds: false,
        allow_unchecked_time_bounds: false,
        expected_nonce: None,
        min_counter: None,
    };
    verify(mqv1_blob, mqg1_sig, canonical_payload, &ctx, policy)
        .map_err(|e| DomainSigningError::VerifyFailed(e.to_string()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}
