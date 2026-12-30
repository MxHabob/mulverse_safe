#![forbid(unsafe_code)]

//! Canonical binary `AAD` builders for Mulverse Safe objects.
//!
//! All `AAD` inputs are domain-separated, versioned, and length-prefixed binary
//! frames — never ambiguous raw JSON or delimiter-joined strings.

use uuid::Uuid;

const AAD_VERSION: u8 = 0x01;

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("AAD field fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Full context binding for an encrypted `MQN1-Sym` / `MQC1-Sym` vault item.
///
/// NOTE: `AAD` alone prevents ciphertext substitution across items/users/versions,
/// but does NOT prevent server-side rollback; pair with [`crate::vault_head::SignedVaultHead`]
/// and an OS-backed local rollback anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultItemAad<'a> {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub item_id: &'a str,
    pub item_kind: &'a str,
    pub key_version: u32,
    pub item_version: u64,
}

impl VaultItemAad<'_> {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.item_id.len() + self.item_kind.len());
        out.extend_from_slice(b"mulverse-safe|aad|vault-item|");
        out.push(AAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.user_id.as_bytes());
        push_len_prefixed(&mut out, self.item_id.as_bytes());
        push_len_prefixed(&mut out, self.item_kind.as_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.item_version.to_be_bytes());
        out
    }
}

/// Context binding for `MQP1` wrappers protecting a `VaultRootBundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultRootAad {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub vault_id: Uuid,
    pub key_version: u32,
}

impl VaultRootAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(84);
        out.extend_from_slice(b"mulverse-safe|aad|vault-root|");
        out.push(AAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.user_id.as_bytes());
        out.extend_from_slice(self.vault_id.as_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out
    }
}

/// Context binding for `MQN1-KEM` wrapped 2-of-3 Digital Legacy shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyShareAad {
    pub org_id: Uuid,
    pub owner_user_id: Uuid,
    pub plan_id: Uuid,
    pub share_index: u8,
    pub policy_version: u32,
}

impl LegacyShareAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(88);
        out.extend_from_slice(b"mulverse-safe|aad|legacy-share|");
        out.push(AAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.owner_user_id.as_bytes());
        out.extend_from_slice(self.plan_id.as_bytes());
        out.push(self.share_index);
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out
    }
}

/// Context binding for the encrypted Digital Legacy vault snapshot (`MQN1-Sym`/`MQC1-Sym`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacySnapshotAad {
    pub org_id: Uuid,
    pub owner_user_id: Uuid,
    pub plan_id: Uuid,
    pub policy_version: u32,
}

impl LegacySnapshotAad {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(90);
        out.extend_from_slice(b"mulverse-safe|aad|legacy-snapshot|");
        out.push(AAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.owner_user_id.as_bytes());
        out.extend_from_slice(self.plan_id.as_bytes());
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out
    }
}

/// Context binding for `MQC1` large file / PCAP / backup streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAad<'a> {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub object_id: &'a str,
    pub purpose: &'a str,
}

impl StreamAad<'_> {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80 + self.object_id.len() + self.purpose.len());
        out.extend_from_slice(b"mulverse-safe|aad|stream|");
        out.push(AAD_VERSION);
        out.extend_from_slice(self.org_id.as_bytes());
        out.extend_from_slice(self.user_id.as_bytes());
        push_len_prefixed(&mut out, self.object_id.as_bytes());
        push_len_prefixed(&mut out, self.purpose.as_bytes());
        out
    }
}
