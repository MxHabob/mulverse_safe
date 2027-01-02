use clap::{Parser, Subcommand};
use safe_app::ports::license::LicenseRuntime;
use safe_crypto::{
    ms_pqv::{LocalPolicy, kdf},
    vault_head::{
        SignedVaultHead, VaultMerkleLeaf, VaultStateHead, verify_vault_head,
        verify_vault_head_ancestry,
    },
};
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "safe", about = "Mulverse Safe CLI Administration Tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize local data directory and license runtime
    Init,
    /// Show current license status and installation ID
    LicenseStatus,
    /// Activate a Mulverse product key
    Activate {
        product_key: String,
        #[arg(long)]
        org_id: Option<Uuid>,
    },
    /// Independently verify a Vault State JSON export offline (MQG1 signature, Merkle root, ancestry, rollback)
    VerifyVault {
        /// Path to a JSON file exported from GET /api/v1/vault/state
        snapshot: PathBuf,
        /// Optional expected 64-char hex parent_head_hash to verify fork-free ancestry
        #[arg(long)]
        expected_parent_hash: Option<String>,
        /// Optional local monotonic minimum epoch to detect rollback attacks
        #[arg(long)]
        min_epoch: Option<u64>,
    },
}

#[derive(Debug, Deserialize)]
struct VaultSnapshotFile {
    identity_mqv1_hex: String,
    signed_vault_head: SignedVaultHeadInput,
    items: Vec<VaultSnapshotItem>,
}

#[derive(Debug, Deserialize)]
struct SignedVaultHeadInput {
    head: VaultStateHeadInput,
    mqg1_signature_hex: String,
}

#[derive(Debug, Deserialize)]
struct VaultStateHeadInput {
    org_id: Uuid,
    user_id: Uuid,
    vault_id: Uuid,
    #[serde(default)]
    device_id: Uuid,
    #[serde(default)]
    parent_head_hash_hex: String,
    vault_epoch: u64,
    key_version: u32,
    item_count: u64,
    merkle_root_hex: String,
    updated_at_unix: u64,
}

#[derive(Debug, Deserialize)]
struct VaultSnapshotItem {
    id: String,
    #[serde(default)]
    kind: String,
    ciphertext: String,
    version: i64,
    deleted: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct VaultVerificationReport {
    verified: bool,
    vault_epoch: u64,
    key_version: u32,
    item_count: u64,
    head_hash_hex: String,
    parent_head_hash_hex: String,
    merkle_root_hex: String,
    opaque_metadata_all: bool,
}

fn decode_hex_32(input: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(input.trim()).map_err(|_| format!("invalid hex in {label}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes (64 hex chars)"))
}

fn verify_vault_snapshot_json(
    json_str: &str,
    expected_parent_hash_hex: Option<&str>,
    min_epoch: Option<u64>,
) -> Result<VaultVerificationReport, String> {
    let snapshot: VaultSnapshotFile =
        serde_json::from_str(json_str).map_err(|e| format!("invalid snapshot JSON: {e}"))?;

    let identity_bytes = hex::decode(snapshot.identity_mqv1_hex.trim())
        .map_err(|_| "invalid hex in identity_mqv1_hex".to_string())?;
    let merkle_root = decode_hex_32(
        &snapshot.signed_vault_head.head.merkle_root_hex,
        "merkle_root_hex",
    )?;
    let parent_trimmed = snapshot.signed_vault_head.head.parent_head_hash_hex.trim();
    let parent_head_hash = if parent_trimmed.is_empty() {
        [0u8; 32]
    } else {
        decode_hex_32(parent_trimmed, "parent_head_hash_hex")?
    };

    let signed = SignedVaultHead {
        head: VaultStateHead {
            org_id: snapshot.signed_vault_head.head.org_id,
            user_id: snapshot.signed_vault_head.head.user_id,
            vault_id: snapshot.signed_vault_head.head.vault_id,
            device_id: snapshot.signed_vault_head.head.device_id,
            parent_head_hash,
            vault_epoch: snapshot.signed_vault_head.head.vault_epoch,
            key_version: snapshot.signed_vault_head.head.key_version,
            item_count: snapshot.signed_vault_head.head.item_count,
            merkle_root,
            updated_at_unix: snapshot.signed_vault_head.head.updated_at_unix,
        },
        mqg1_signature_hex: snapshot.signed_vault_head.mqg1_signature_hex,
    };

    let leaves: Vec<VaultMerkleLeaf> = snapshot
        .items
        .iter()
        .map(|item| VaultMerkleLeaf {
            item_id: item.id.clone(),
            item_version: item.version.max(0) as u64,
            deleted: item.deleted,
            ciphertext_sha256: kdf::sha256(item.ciphertext.as_bytes()),
        })
        .collect();

    let verified_epoch = verify_vault_head(
        &identity_bytes,
        &signed,
        min_epoch,
        Some(&leaves),
        &LocalPolicy::mulverse_vault(),
    )
    .map_err(|e| e.to_string())?;

    if let Some(expected_hex) = expected_parent_hash_hex {
        let expected_parent = decode_hex_32(expected_hex, "expected_parent_hash")?;
        verify_vault_head_ancestry(expected_parent, &signed).map_err(|e| e.to_string())?;
    }

    let opaque_metadata_all = snapshot.items.iter().all(|item| item.kind == "opaque");

    Ok(VaultVerificationReport {
        verified: true,
        vault_epoch: verified_epoch,
        key_version: signed.head.key_version,
        item_count: signed.head.item_count,
        head_hash_hex: hex::encode(signed.head.head_hash()),
        parent_head_hash_hex: hex::encode(signed.head.parent_head_hash),
        merkle_root_hex: hex::encode(signed.head.merkle_root),
        opaque_metadata_all,
    })
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if let Commands::VerifyVault {
        snapshot,
        expected_parent_hash,
        min_epoch,
    } = cli.command
    {
        let raw = match std::fs::read_to_string(&snapshot) {
            Ok(content) => content,
            Err(err) => {
                eprintln!("Failed to read {}: {err}", snapshot.display());
                std::process::exit(1);
            }
        };
        match verify_vault_snapshot_json(&raw, expected_parent_hash.as_deref(), min_epoch) {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize verification report")
                );
                return;
            }
            Err(err) => {
                eprintln!("Verification failed: {err}");
                std::process::exit(1);
            }
        }
    }

    let data_dir = std::env::var("SAFE_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"));
    let _ = std::fs::create_dir_all(&data_dir);
    let mulverse_url = std::env::var("MULVERSE_API_URL")
        .unwrap_or_else(|_| "https://api.mulverse.com".to_string());

    let runtime =
        MulverseLicenseRuntime::new(&data_dir, env!("CARGO_PKG_VERSION"), Some(&mulverse_url))
            .expect("Failed to initialize license runtime");
    let _ = runtime.initialize().await;

    match cli.command {
        Commands::Init => {
            println!(
                "Initialized Mulverse Safe. Installation ID: {}",
                runtime.installation_id()
            );
        }
        Commands::LicenseStatus => {
            let dto = runtime.current_state_dto();
            println!("Installation ID: {}", runtime.installation_id());
            println!("State: {:?}", dto.state);
            println!("Plan: {:?}", dto.plan_name);
        }
        Commands::Activate {
            product_key,
            org_id,
        } => {
            let org = org_id.unwrap_or_else(Uuid::new_v4);
            match runtime.activate_product_key(&product_key, org).await {
                Ok(_) => println!("License activated successfully."),
                Err(err) => eprintln!("Activation failed: {err}"),
            }
        }
        Commands::VerifyVault { .. } => unreachable!("handled offline above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_crypto::{
        ms_pqv::{HybridSigner, suites},
        vault_head::{compute_vault_merkle_root, sign_vault_head},
    };

    fn build_signed_snapshot_json(
        kind: &str,
        ciphertext: &str,
        vault_epoch: u64,
        parent_head_hash: [u8; 32],
    ) -> (String, VaultStateHead) {
        let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
        let leaf = VaultMerkleLeaf {
            item_id: "item-1".to_string(),
            item_version: vault_epoch,
            deleted: false,
            ciphertext_sha256: kdf::sha256(ciphertext.as_bytes()),
        };
        let root = compute_vault_merkle_root(&[leaf]);
        let head = VaultStateHead {
            org_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            parent_head_hash,
            vault_epoch,
            key_version: 1,
            item_count: 1,
            merkle_root: root,
            updated_at_unix: 1_798_000_000,
        };
        let signed = sign_vault_head(&signer, head.clone()).unwrap();
        let json = serde_json::json!({
            "identity_mqv1_hex": hex::encode(signer.verification_blob()),
            "signed_vault_head": {
                "head": {
                    "org_id": head.org_id,
                    "user_id": head.user_id,
                    "vault_id": head.vault_id,
                    "device_id": head.device_id,
                    "parent_head_hash_hex": hex::encode(head.parent_head_hash),
                    "vault_epoch": head.vault_epoch,
                    "key_version": head.key_version,
                    "item_count": head.item_count,
                    "merkle_root_hex": hex::encode(head.merkle_root),
                    "updated_at_unix": head.updated_at_unix
                },
                "mqg1_signature_hex": signed.mqg1_signature_hex
            },
            "items": [
                {
                    "id": "item-1",
                    "kind": kind,
                    "ciphertext": ciphertext,
                    "version": vault_epoch,
                    "deleted": false
                }
            ]
        })
        .to_string();
        (json, head)
    }

    #[test]
    fn verify_vault_accepts_valid_signed_snapshot() {
        let parent = [0x11u8; 32];
        let (json, head) = build_signed_snapshot_json("opaque", "MQC1:valid", 5, parent);
        let report =
            verify_vault_snapshot_json(&json, Some(&hex::encode(parent)), Some(5)).unwrap();
        assert!(report.verified);
        assert!(report.opaque_metadata_all);
        assert_eq!(report.vault_epoch, 5);
        assert_eq!(report.head_hash_hex, hex::encode(head.head_hash()));
    }

    #[test]
    fn verify_vault_rejects_tampered_ciphertext() {
        let (json, _) = build_signed_snapshot_json("opaque", "MQC1:original", 2, [0u8; 32]);
        let tampered = json.replace("MQC1:original", "MQC1:tampered");
        let err = verify_vault_snapshot_json(&tampered, None, None).unwrap_err();
        assert!(err.to_lowercase().contains("merkle"), "got: {err}");
    }

    #[test]
    fn verify_vault_rejects_wrong_parent_hash() {
        let (json, _) = build_signed_snapshot_json("opaque", "MQC1:valid", 3, [0x22u8; 32]);
        let err =
            verify_vault_snapshot_json(&json, Some(&hex::encode([0x99u8; 32])), None).unwrap_err();
        assert!(
            err.to_lowercase().contains("parent_head_hash"),
            "got: {err}"
        );
    }

    #[test]
    fn verify_vault_rejects_rollback_below_min_epoch() {
        let (json, _) = build_signed_snapshot_json("opaque", "MQC1:valid", 4, [0u8; 32]);
        let err = verify_vault_snapshot_json(&json, None, Some(5)).unwrap_err();
        assert!(err.to_lowercase().contains("rollback"), "got: {err}");
    }
}
