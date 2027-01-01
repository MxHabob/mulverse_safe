#![forbid(unsafe_code)]

//! **Mulverse Safe Cryptography Integration Crate (`safe-crypto`)**.
//!
//! Application-specific layer built on top of the standalone **`MS-PQV v1`**
//! crate ([`ms_pqv`]). Encapsulates all Mulverse Safe domain contexts, signed
//! monotonic Vault State Heads, 2-of-3 Digital Legacy zero-plaintext-share guards,
//! hybrid `MQG1` adapters for mobile rules / agent policies / licenses, and
//! server-side Argon2id HTTP 429 admission control.

pub use ms_pqv;

pub mod aad;
pub mod admission;
pub mod legacy;
pub mod signing_domains;
pub mod vault_head;

#[cfg(test)]
mod tests {
    use super::*;
    use ms_pqv::{HybridKem, HybridSigner, KemFamily, LocalPolicy, shamir, suites};
    use uuid::Uuid;

    #[test]
    fn test_vault_head_merkle_bootstrap_and_rollback_detection() {
        let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
        let leaves = vec![
            vault_head::VaultMerkleLeaf {
                item_id: "item-b".to_owned(),
                item_version: 2,
                deleted: false,
                ciphertext_sha256: [0x22; 32],
            },
            vault_head::VaultMerkleLeaf {
                item_id: "item-a".to_owned(),
                item_version: 1,
                deleted: false,
                ciphertext_sha256: [0x11; 32],
            },
        ];
        let root = vault_head::compute_vault_merkle_root(&leaves);
        // Order-independent canonical Merkle root
        let mut reversed = leaves.clone();
        reversed.reverse();
        assert_eq!(root, vault_head::compute_vault_merkle_root(&reversed));

        let head5 = vault_head::VaultStateHead {
            org_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            parent_head_hash: [0u8; 32],
            vault_epoch: 5,
            key_version: 1,
            item_count: 2,
            merkle_root: root,
            updated_at_unix: 1_798_000_000,
        };
        let signed5 = vault_head::sign_vault_head(&signer, head5.clone()).unwrap();

        // Bootstrap (no local anchor yet) succeeds & returns epoch 5 to pin
        let pinned = vault_head::verify_vault_head(
            signer.verification_blob(),
            &signed5,
            None,
            Some(&leaves),
            &LocalPolicy::mulverse_vault(),
        )
        .unwrap();
        assert_eq!(pinned, 5);

        // Rollback attack (epoch 4 presented while local anchor is at 5) MUST fail!
        let mut head4 = head5;
        head4.vault_epoch = 4;
        let signed4 = vault_head::sign_vault_head(&signer, head4).unwrap();
        let err = vault_head::verify_vault_head(
            signer.verification_blob(),
            &signed4,
            Some(5),
            Some(&leaves),
            &LocalPolicy::mulverse_vault(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vault_head::VaultHeadError::RollbackDetected {
                anchor_epoch: 5,
                received_epoch: 4,
            }
        ));

        // Server-side epoch conflict check (multi-device 409)
        assert!(matches!(
            vault_head::check_server_epoch_advance(5, Some(4), Some(6)),
            Err(vault_head::VaultHeadError::EpochConflict { .. })
        ));
        assert_eq!(
            vault_head::check_server_epoch_advance(5, Some(5), Some(6)).unwrap(),
            6
        );
    }

    #[test]
    fn test_vault_head_ancestry_chain_and_fork_rejection() {
        let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
        let root = vault_head::compute_vault_merkle_root(&[]);
        let head5 = vault_head::VaultStateHead {
            org_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            vault_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            parent_head_hash: [0u8; 32],
            vault_epoch: 5,
            key_version: 1,
            item_count: 0,
            merkle_root: root,
            updated_at_unix: 1_798_000_000,
        };
        let bytes5 = head5.to_canonical_bytes();
        assert_eq!(bytes5.len(), 161);
        assert_eq!(
            vault_head::VaultStateHead::from_canonical_bytes(&bytes5).unwrap(),
            head5
        );

        let mut head6 = head5.clone();
        head6.vault_epoch = 6;
        head6.parent_head_hash = head5.head_hash();
        let signed6 = vault_head::sign_vault_head(&signer, head6.clone()).unwrap();
        assert!(vault_head::verify_vault_head_ancestry(head5.head_hash(), &signed6).is_ok());

        let mut forked = head6;
        forked.parent_head_hash = [0xAA; 32];
        let signed_fork = vault_head::sign_vault_head(&signer, forked).unwrap();
        assert!(matches!(
            vault_head::verify_vault_head_ancestry(head5.head_hash(), &signed_fork),
            Err(vault_head::VaultHeadError::ParentHeadMismatch)
        ));
    }

    #[test]
    fn test_legacy_zero_plaintext_share_guard_and_signed_manifest() {
        // single_digital mode permanently rejected
        assert!(matches!(
            legacy::reject_plaintext_share_on_server("single_digital", None),
            Err(legacy::LegacyCryptoError::ForbiddenServerPlaintextMode)
        ));

        // Plaintext MVL1 / MSPQV-SH1 / MQH1 rejected unconditionally
        assert!(matches!(
            legacy::reject_plaintext_share_on_server("single_paper", Some("MVL1-3-abc")),
            Err(legacy::LegacyCryptoError::PlaintextShareRejected)
        ));
        assert!(matches!(
            legacy::reject_plaintext_share_on_server("dual_heir", Some("MSPQV-SH1-AAAA")),
            Err(legacy::LegacyCryptoError::PlaintextShareRejected)
        ));
        let shares = shamir::split_secret(&[0x77u8; 32], 2, 3).unwrap();
        assert!(matches!(
            legacy::reject_plaintext_share_on_server("dual_heir", Some(&hex::encode(&*shares[2]))),
            Err(legacy::LegacyCryptoError::PlaintextShareRejected)
        ));

        // MQN1-KEM wrapped share accepted by server
        let heir_kem = HybridKem::generate(KemFamily::XWing).unwrap();
        let wrapped = ms_pqv::seal_kem(
            heir_kem.public_blob(),
            &shares[0],
            b"legacy-aad",
            suites::SUITE_MQN1_XWING_AES256GCM,
            true,
        )
        .unwrap();
        legacy::reject_plaintext_share_on_server("heir_kem_2of3", Some(&hex::encode(&wrapped)))
            .unwrap();

        // Garbage prefixed with hex("MQN1") and MQN1-Sym envelopes MUST be rejected!
        assert!(matches!(
            legacy::reject_plaintext_share_on_server("heir_kem_2of3", Some("4d514e31deadbeef")),
            Err(legacy::LegacyCryptoError::PlaintextShareRejected)
        ));
        let sym_wrapped = ms_pqv::seal_sym(
            &[0x42u8; 32],
            &[0x01u8; 8],
            &shares[0],
            b"legacy-aad",
            suites::SUITE_MQN1_SYM_AES256GCM,
            true,
        )
        .unwrap();
        assert!(matches!(
            legacy::reject_plaintext_share_on_server(
                "heir_kem_2of3",
                Some(&hex::encode(&sym_wrapped)),
            ),
            Err(legacy::LegacyCryptoError::PlaintextShareRejected)
        ));

        // Signed LegacyPolicyManifest catches substituted share!
        let owner_signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
        let commits = [
            shamir::share_commitment(&shares[0]).unwrap(),
            shamir::share_commitment(&shares[1]).unwrap(),
            shamir::share_commitment(&shares[2]).unwrap(),
        ];
        let manifest = legacy::LegacyPolicyManifest {
            plan_id: Uuid::new_v4(),
            org_id: Uuid::new_v4(),
            owner_user_id: Uuid::new_v4(),
            threshold: 2,
            total_shares: 3,
            policy_version: 1,
            silence_days: 60,
            grace_hours: 72,
            revoked: false,
            share_commitments: commits,
            heir_rids: vec![heir_kem.recipient_id()],
        };
        let signed = legacy::sign_legacy_manifest(&owner_signer, manifest).unwrap();

        legacy::verify_legacy_manifest_and_shares(
            owner_signer.verification_blob(),
            &signed,
            &[shares[0].as_slice(), shares[1].as_slice()],
            1,
            &LocalPolicy::standard(),
        )
        .unwrap();

        // Server substitutes a forged share 2 -> caught immediately!
        let forged_shares = shamir::split_secret(&[0x99u8; 32], 2, 3).unwrap();
        assert!(matches!(
            legacy::verify_legacy_manifest_and_shares(
                owner_signer.verification_blob(),
                &signed,
                &[shares[0].as_slice(), forged_shares[1].as_slice()],
                1,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::ShareCommitmentMismatch)
        ));

        // Below threshold (1 share) MUST be rejected even if valid.
        assert!(matches!(
            legacy::verify_legacy_manifest_and_shares(
                owner_signer.verification_blob(),
                &signed,
                &[shares[0].as_slice()],
                1,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::InsufficientShares {
                provided: 1,
                required: 2
            })
        ));

        // Empty share list MUST be rejected.
        assert!(matches!(
            legacy::verify_legacy_manifest_and_shares(
                owner_signer.verification_blob(),
                &signed,
                &[],
                1,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::InsufficientShares {
                provided: 0,
                required: 2
            })
        ));

        // Duplicate share index MUST be rejected (same share twice is not 2 distinct shares).
        assert!(matches!(
            legacy::verify_legacy_manifest_and_shares(
                owner_signer.verification_blob(),
                &signed,
                &[shares[0].as_slice(), shares[0].as_slice()],
                1,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::DuplicateShareIndex { index: 1 })
        ));

        // An MQG1 signature counter that does not equal manifest.policy_version
        // MUST be rejected even if the signature is otherwise valid.
        let payload = signed.manifest.to_canonical_bytes().unwrap();
        let wrong_counter_opts = ms_pqv::SignOptions {
            domain_purpose: legacy::DOMAIN_LEGACY_MANIFEST,
            not_before: None,
            expires_at: None,
            nonce: None,
            counter: Some(2),
        };
        let wrong_counter_sig = owner_signer.sign(&payload, &wrong_counter_opts).unwrap();
        let wrong_counter_signed = legacy::SignedLegacyManifest {
            manifest: signed.manifest.clone(),
            mqg1_signature_hex: hex::encode(wrong_counter_sig),
        };
        assert!(matches!(
            legacy::verify_legacy_manifest(
                owner_signer.verification_blob(),
                &wrong_counter_signed,
                1,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::InvalidSignature(_))
        ));

        // A valid manifest whose policy_version is below the required minimum
        // MUST be rejected before signature verification.
        assert!(matches!(
            legacy::verify_legacy_manifest(
                owner_signer.verification_blob(),
                &signed,
                2,
                &LocalPolicy::standard(),
            ),
            Err(legacy::LegacyCryptoError::InvalidManifest(_))
        ));
    }

    #[test]
    fn test_mobile_rules_bundle_requires_valid_time_bounds() {
        use crate::signing_domains;
        use ms_pqv::signing::HybridSigner;

        let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
        let payload = b"canonical-mobile-rules-payload";
        let now = 1_800_000_000u64;

        // Signed with bounded validity -> verifies inside window, fails outside.
        let sig = signing_domains::sign_mobile_rules_bundle(
            &signer,
            payload,
            7,
            Some(now - 60),
            Some(now + 3600),
        )
        .unwrap();
        signing_domains::verify_mobile_rules_bundle(
            signer.verification_blob(),
            &sig,
            payload,
            now,
            Some(7),
            &LocalPolicy::standard(),
        )
        .unwrap();
        assert!(matches!(
            signing_domains::verify_mobile_rules_bundle(
                signer.verification_blob(),
                &sig,
                payload,
                now + 7200,
                Some(7),
                &LocalPolicy::standard(),
            ),
            Err(signing_domains::DomainSigningError::VerifyFailed(_))
        ));

        // Signed without time bounds -> MUST be rejected.
        let unbounded =
            signing_domains::sign_mobile_rules_bundle(&signer, payload, 8, None, None).unwrap();
        assert!(matches!(
            signing_domains::verify_mobile_rules_bundle(
                signer.verification_blob(),
                &unbounded,
                payload,
                now,
                Some(8),
                &LocalPolicy::standard(),
            ),
            Err(signing_domains::DomainSigningError::VerifyFailed(_))
        ));
    }

    #[tokio::test]
    async fn test_argon2_admission_gate_returns_429_when_full() {
        let gate = admission::Argon2AdmissionGate::new(1, 0);
        let _permit = gate.acquire().await.unwrap();
        assert_eq!(
            gate.acquire().await.err(),
            Some(admission::AdmissionError::Busy429)
        );
    }
}
