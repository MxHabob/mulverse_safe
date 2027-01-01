#![forbid(unsafe_code)]

//! Signed monotonic Vault State Head (`MQG1`, domain `vault.state.head`),
//! second-preimage-safe Merkle root, new-device bootstrap verification, and
//! rollback-anchor protection.

use ms_pqv::{HybridSigner, LocalPolicy, SignOptions, VerifyContext, kdf, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const DOMAIN_VAULT_STATE_HEAD: &str = "vault.state.head";
const HEAD_MAGIC: &[u8; 4] = b"MSVH";
const HEAD_VERSION_V1: u8 = 0x01;
const HEAD_VERSION: u8 = 0x02;
// v1: magic(4) + ver(1) + org(16) + user(16) + vault(16) + epoch(8) + kv(4) + count(8) + merkle(32) + ts(8) = 113 B
const HEAD_CANONICAL_LEN_V1: usize = 113;
// v2: v1 + device_id(16) + parent_head_hash(32) = 161 B
const HEAD_CANONICAL_LEN: usize = 161;

#[derive(Debug, Error)]
pub enum VaultHeadError {
    #[error("invalid vault state head encoding")]
    InvalidEncoding,
    #[error("vault state head signature invalid: {0}")]
    InvalidSignature(String),
    #[error(
        "vault rollback detected: local anchor epoch {anchor_epoch} > remote epoch {received_epoch}"
    )]
    RollbackDetected {
        anchor_epoch: u64,
        received_epoch: u64,
    },
    #[error(
        "multi-device epoch conflict: expected base epoch {expected_epoch}, server at {server_epoch}"
    )]
    EpochConflict {
        expected_epoch: u64,
        server_epoch: u64,
    },
    #[error("vault head parent_head_hash mismatch (fork or stale parent)")]
    ParentHeadMismatch,
    #[error("merkle root mismatch against synced ciphertext items")]
    MerkleMismatch,
}

/// Canonical leaf metadata committed into the vault Merkle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMerkleLeaf {
    pub item_id: String,
    pub item_version: u64,
    pub deleted: bool,
    pub ciphertext_sha256: [u8; 32],
}

/// Compute a canonical, deterministic, second-preimage-resistant SHA-256 Merkle root
/// over all active and tombstone encrypted vault items.
#[must_use]
pub fn compute_vault_merkle_root(leaves: &[VaultMerkleLeaf]) -> [u8; 32] {
    if leaves.is_empty() {
        return kdf::sha256(b"mulverse-safe|vault-merkle|empty|v1");
    }

    let mut sorted = leaves.to_vec();
    sorted.sort_by(|a, b| a.item_id.cmp(&b.item_id));

    let mut level: Vec<[u8; 32]> = sorted
        .iter()
        .map(|leaf| {
            let id_len = u32::try_from(leaf.item_id.len())
                .expect("id fits u32")
                .to_be_bytes();
            let ver_be = leaf.item_version.to_be_bytes();
            let del = [u8::from(leaf.deleted)];
            kdf::sha256_parts(&[
                b"\x00MS-VAULT-LEAF-v1|",
                &id_len,
                leaf.item_id.as_bytes(),
                &ver_be,
                &del,
                &leaf.ciphertext_sha256,
            ])
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            next.push(kdf::sha256_parts(&[b"\x01MS-VAULT-NODE-v1|", left, right]));
        }
        level = next;
    }
    level[0]
}

/// Canonical Vault State Head signed by the vault's derived `vault_identity_signer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStateHead {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub vault_id: Uuid,
    #[serde(default)]
    pub device_id: Uuid,
    #[serde(default)]
    pub parent_head_hash: [u8; 32],
    pub vault_epoch: u64,
    pub key_version: u32,
    pub item_count: u64,
    pub merkle_root: [u8; 32],
    pub updated_at_unix: u64,
}

impl VaultStateHead {
    /// Canonical 161-byte binary encoding (v2) signed under `MQG1`.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEAD_CANONICAL_LEN);
        out.extend_from_slice(HEAD_MAGIC);
        out.push(HEAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.user_id.as_bytes());
        out.extend_from_slice(self.vault_id.as_bytes());
        out.extend_from_slice(self.device_id.as_bytes());
        out.extend_from_slice(&self.parent_head_hash);
        out.extend_from_slice(&self.vault_epoch.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.item_count.to_be_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&self.updated_at_unix.to_be_bytes());
        out
    }

    /// SHA-256 hash over this head's canonical bytes (used as `parent_head_hash` for its successor).
    #[must_use]
    pub fn head_hash(&self) -> [u8; 32] {
        kdf::sha256(&self.to_canonical_bytes())
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, VaultHeadError> {
        if bytes.len() < 5 || &bytes[0..4] != HEAD_MAGIC {
            return Err(VaultHeadError::InvalidEncoding);
        }
        match bytes[4] {
            HEAD_VERSION_V1 => {
                if bytes.len() != HEAD_CANONICAL_LEN_V1 {
                    return Err(VaultHeadError::InvalidEncoding);
                }
                let org_id = Uuid::from_bytes(bytes[5..21].try_into().expect("16"));
                let user_id = Uuid::from_bytes(bytes[21..37].try_into().expect("16"));
                let vault_id = Uuid::from_bytes(bytes[37..53].try_into().expect("16"));
                let vault_epoch = u64::from_be_bytes(bytes[53..61].try_into().expect("8"));
                let key_version = u32::from_be_bytes(bytes[61..65].try_into().expect("4"));
                let item_count = u64::from_be_bytes(bytes[65..73].try_into().expect("8"));
                let merkle_root: [u8; 32] = bytes[73..105].try_into().expect("32");
                let updated_at_unix = u64::from_be_bytes(bytes[105..113].try_into().expect("8"));
                if key_version == 0 {
                    return Err(VaultHeadError::InvalidEncoding);
                }
                Ok(Self {
                    org_id,
                    user_id,
                    vault_id,
                    device_id: Uuid::nil(),
                    parent_head_hash: [0u8; 32],
                    vault_epoch,
                    key_version,
                    item_count,
                    merkle_root,
                    updated_at_unix,
                })
            }
            HEAD_VERSION => {
                if bytes.len() != HEAD_CANONICAL_LEN {
                    return Err(VaultHeadError::InvalidEncoding);
                }
                let org_id = Uuid::from_bytes(bytes[5..21].try_into().expect("16"));
                let user_id = Uuid::from_bytes(bytes[21..37].try_into().expect("16"));
                let vault_id = Uuid::from_bytes(bytes[37..53].try_into().expect("16"));
                let device_id = Uuid::from_bytes(bytes[53..69].try_into().expect("16"));
                let parent_head_hash: [u8; 32] = bytes[69..101].try_into().expect("32");
                let vault_epoch = u64::from_be_bytes(bytes[101..109].try_into().expect("8"));
                let key_version = u32::from_be_bytes(bytes[109..113].try_into().expect("4"));
                let item_count = u64::from_be_bytes(bytes[113..121].try_into().expect("8"));
                let merkle_root: [u8; 32] = bytes[121..153].try_into().expect("32");
                let updated_at_unix = u64::from_be_bytes(bytes[153..161].try_into().expect("8"));
                if key_version == 0 {
                    return Err(VaultHeadError::InvalidEncoding);
                }
                Ok(Self {
                    org_id,
                    user_id,
                    vault_id,
                    device_id,
                    parent_head_hash,
                    vault_epoch,
                    key_version,
                    item_count,
                    merkle_root,
                    updated_at_unix,
                })
            }
            _ => Err(VaultHeadError::InvalidEncoding),
        }
    }
}

/// Wire transport container for a signed `VaultStateHead`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedVaultHead {
    pub head: VaultStateHead,
    /// Hex-encoded `MQG1` hybrid signature over `head.to_canonical_bytes()`.
    pub mqg1_signature_hex: String,
}

/// Sign a [`VaultStateHead`] using the vault's derived `vault_identity_signer` (`MQG1`).
pub fn sign_vault_head(
    signer: &HybridSigner,
    head: VaultStateHead,
) -> Result<SignedVaultHead, VaultHeadError> {
    let payload = head.to_canonical_bytes();
    let opts = SignOptions {
        domain_purpose: DOMAIN_VAULT_STATE_HEAD,
        not_before: None,
        expires_at: None,
        nonce: None,
        counter: Some(head.vault_epoch),
    };
    let sig = signer
        .sign(&payload, &opts)
        .map_err(|e| VaultHeadError::InvalidSignature(e.to_string()))?;
    Ok(SignedVaultHead {
        head,
        mqg1_signature_hex: hex::encode(sig),
    })
}

/// Verify a [`SignedVaultHead`] against `identity_mqv1`, optional synced leaves,
/// and the trusted local monotonic anchor (`local_anchor_epoch`).
///
/// For first-time **New-Device Bootstrap**, pass `local_anchor_epoch = None`:
/// the `MQG1` signature under the vault's own derived `identity_mqv1` key is
/// verified strictly BEFORE the caller pins `head.vault_epoch` in OS secure storage.
pub fn verify_vault_head(
    identity_mqv1: &[u8],
    signed: &SignedVaultHead,
    local_anchor_epoch: Option<u64>,
    synced_leaves: Option<&[VaultMerkleLeaf]>,
    policy: &LocalPolicy,
) -> Result<u64, VaultHeadError> {
    let sig_bytes = hex::decode(&signed.mqg1_signature_hex)
        .map_err(|_| VaultHeadError::InvalidSignature("invalid hex".to_owned()))?;
    let payload = signed.head.to_canonical_bytes();

    let ctx = VerifyContext {
        expected_domain: DOMAIN_VAULT_STATE_HEAD,
        now_unix: None,
        max_clock_skew_secs: 0,
        require_time_bounds: false,
        allow_unchecked_time_bounds: false,
        expected_nonce: None,
        min_counter: None,
    };

    let meta = verify(identity_mqv1, &sig_bytes, &payload, &ctx, policy)
        .map_err(|e| VaultHeadError::InvalidSignature(e.to_string()))?;

    if meta.counter != Some(signed.head.vault_epoch) {
        return Err(VaultHeadError::InvalidSignature(
            "MQG1 counter does not match vault_epoch".to_owned(),
        ));
    }

    if let Some(anchor) = local_anchor_epoch
        && signed.head.vault_epoch < anchor
    {
        return Err(VaultHeadError::RollbackDetected {
            anchor_epoch: anchor,
            received_epoch: signed.head.vault_epoch,
        });
    }

    if let Some(leaves) = synced_leaves {
        let computed = compute_vault_merkle_root(leaves);
        if !kdf::ct_eq(&computed, &signed.head.merkle_root)
            || (leaves.len() as u64) != signed.head.item_count
        {
            return Err(VaultHeadError::MerkleMismatch);
        }
    }

    Ok(signed.head.vault_epoch)
}

/// Verify that a newly submitted signed vault head chains directly onto `expected_parent_hash`.
pub fn verify_vault_head_ancestry(
    expected_parent_hash: [u8; 32],
    signed: &SignedVaultHead,
) -> Result<(), VaultHeadError> {
    if !kdf::ct_eq(&signed.head.parent_head_hash, &expected_parent_hash) {
        return Err(VaultHeadError::ParentHeadMismatch);
    }
    Ok(())
}

/// Server-side monotonic epoch comparison for optimistic concurrency (`409 Conflict`).
pub fn check_server_epoch_advance(
    current_server_epoch: u64,
    expected_base_epoch: Option<u64>,
    next_epoch: Option<u64>,
) -> Result<u64, VaultHeadError> {
    if let Some(expected) = expected_base_epoch
        && expected != current_server_epoch
    {
        return Err(VaultHeadError::EpochConflict {
            expected_epoch: expected,
            server_epoch: current_server_epoch,
        });
    }
    if let Some(next) = next_epoch {
        if next <= current_server_epoch && current_server_epoch > 0 {
            return Err(VaultHeadError::RollbackDetected {
                anchor_epoch: current_server_epoch,
                received_epoch: next,
            });
        }
        return Ok(next);
    }
    Ok(current_server_epoch.saturating_add(1))
}
