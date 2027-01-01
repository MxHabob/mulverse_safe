use chrono::Utc;
use safe_infra::db::connect_database;
use safe_infra::entities::vault_items;
use safe_infra::migrations::{Migrator, MigratorTrait};
use safe_infra::repositories::{
    AuthRepository, MobileRepository, VaultItemRecord, VaultRepository,
};
use sea_orm::{ColumnTrait, ConnectionTrait, Database, EntityTrait, QueryFilter, Statement};

#[tokio::test]
async fn migrations_up_idempotent_and_refresh_work() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    db.execute_unprepared("PRAGMA foreign_keys = ON;")
        .await
        .unwrap();

    // First up
    Migrator::up(&db, None).await.unwrap();
    let applied = Migrator::get_applied_migrations(&db).await.unwrap();
    assert_eq!(applied.len(), 7);

    // Idempotent second up
    Migrator::up(&db, None).await.unwrap();
    let pending = Migrator::get_pending_migrations(&db).await.unwrap();
    assert_eq!(pending.len(), 0);

    // Refresh (down all + up all)
    Migrator::refresh(&db).await.unwrap();
    let applied_after = Migrator::get_applied_migrations(&db).await.unwrap();
    assert_eq!(applied_after.len(), 7);
}

#[tokio::test]
async fn repositories_auth_vault_rules_and_foreign_key_cascade_work() {
    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db.clone(), "test-secret-123".to_string());
    let vault = VaultRepository::new(db.clone());
    let mobile = MobileRepository::new(db.clone(), None);
    mobile.ensure_default_rule_bundle().await.unwrap();

    // Register & login
    let session = auth
        .register(
            "founder@mulverse.com",
            "StrongPass!2026",
            "Mohamed",
            "Mulverse Corp",
        )
        .await
        .unwrap();
    assert_eq!(session.role, "owner");

    let logged_in = auth
        .login("founder@mulverse.com", "StrongPass!2026")
        .await
        .unwrap();
    assert_eq!(logged_in.user_id, session.user_id);

    // Refresh token rotation
    let refreshed = auth.refresh(&session.refresh_token).await.unwrap();
    assert_ne!(refreshed.refresh_token, session.refresh_token);

    // Vault sync
    let synced = vault
        .sync_vault(
            session.user_id,
            session.organization_id,
            vec![VaultItemRecord {
                id: "item-1".to_string(),
                kind: "password".to_string(),
                ciphertext: "ZW5jcnlwdGVk".to_string(),
                nonce: "bm9uY2U=".to_string(),
                version: 1,
                deleted: false,
                updated_at: Utc::now(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(synced.len(), 1);

    // Default signed rule bundle (now mandatory hybrid MQG1, dedicated key, never JWT_SECRET!)
    let bundle = mobile.latest_rule_bundle().await.unwrap();
    assert!(!bundle.signature_ed25519.is_empty());
    assert!(bundle.signature_mqg1.is_some());
    assert!(bundle.verification_key_mqv1.is_some());
    assert_ne!(bundle.public_key_id, "c1208ae1-6d8f-49bf-adb0-5c639c47c3a5");
    let sig_bytes = hex::decode(bundle.signature_mqg1.as_deref().unwrap()).unwrap();
    let vk_bytes = hex::decode(bundle.verification_key_mqv1.as_deref().unwrap()).unwrap();
    let verified_meta = safe_crypto::signing_domains::verify_mobile_rules_bundle(
        &vk_bytes,
        &sig_bytes,
        bundle.rules_json.as_bytes(),
        Utc::now().timestamp().max(0) as u64,
        Some(1),
        &safe_crypto::ms_pqv::LocalPolicy::standard(),
    )
    .unwrap();
    assert_eq!(hex::encode(verified_meta.key_id), bundle.public_key_id);
    let parsed_rules: serde_json::Value = serde_json::from_str(&bundle.rules_json).unwrap();
    assert_eq!(parsed_rules["version"], bundle.version);

    // Repeated reads are idempotent while the active MQG1 bundle is valid.
    let bundle_again = mobile.latest_rule_bundle().await.unwrap();
    assert_eq!(bundle_again.version, bundle.version);

    // A legacy/corrupted active signature is rotated out on read so clients
    // never receive a bundle they must fail closed on.
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE rule_bundles SET signature_ed25519 = $1 WHERE version = $2",
        vec!["00".repeat(64).into(), bundle.version.clone().into()],
    ))
    .await
    .unwrap();
    let rotated = mobile.latest_rule_bundle().await.unwrap();
    assert_ne!(rotated.version, bundle.version);
    let rotated_sig = hex::decode(rotated.signature_mqg1.as_deref().unwrap()).unwrap();
    let rotated_vk = hex::decode(rotated.verification_key_mqv1.as_deref().unwrap()).unwrap();
    let rotated_meta = safe_crypto::signing_domains::verify_mobile_rules_bundle(
        &rotated_vk,
        &rotated_sig,
        rotated.rules_json.as_bytes(),
        Utc::now().timestamp().max(0) as u64,
        Some(1),
        &safe_crypto::ms_pqv::LocalPolicy::standard(),
    )
    .unwrap();
    assert_eq!(hex::encode(rotated_meta.key_id), rotated.public_key_id);

    // Vault epoch conflict & rollback rejection (HTTP 409) + persisted SignedVaultHead (`MQG1`)
    let conflict = vault
        .sync_vault_checked(session.user_id, session.organization_id, Some(99), vec![])
        .await;
    assert!(matches!(
        conflict,
        Err(safe_infra::repositories::RepoError::Conflict(_))
    ));

    let vault_signer = safe_crypto::ms_pqv::HybridSigner::generate(
        safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
    )
    .unwrap();
    let vault_id = uuid::Uuid::new_v4();
    let expected_leaf = safe_crypto::vault_head::VaultMerkleLeaf {
        item_id: "item-1".to_string(),
        item_version: 1,
        deleted: false,
        ciphertext_sha256: safe_crypto::ms_pqv::kdf::sha256(b"ZW5jcnlwdGVk"),
    };
    let expected_root = safe_crypto::vault_head::compute_vault_merkle_root(&[expected_leaf]);
    let head2 = safe_crypto::vault_head::VaultStateHead {
        org_id: session.organization_id,
        user_id: session.user_id,
        vault_id,
        device_id: uuid::Uuid::new_v4(),
        parent_head_hash: [0u8; 32],
        vault_epoch: 2,
        key_version: 1,
        item_count: 1,
        merkle_root: expected_root,
        updated_at_unix: 1_798_000_000,
    };
    let signed_head2 =
        safe_crypto::vault_head::sign_vault_head(&vault_signer, head2.clone()).unwrap();
    let id_mqv1_hex = hex::encode(vault_signer.verification_blob());
    let synced_with_head = vault
        .sync_vault_with_head(
            session.user_id,
            session.organization_id,
            Some(1),
            Some(signed_head2),
            Some(id_mqv1_hex.clone()),
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(synced_with_head.server_epoch, 2);
    assert!(synced_with_head.signed_vault_head.is_some());
    assert_eq!(
        synced_with_head.identity_mqv1_hex.as_deref(),
        Some(id_mqv1_hex.as_str())
    );

    // Forked head with wrong parent_head_hash MUST be rejected with Conflict (409).
    let forked_head3 = safe_crypto::vault_head::VaultStateHead {
        org_id: session.organization_id,
        user_id: session.user_id,
        vault_id,
        device_id: head2.device_id,
        parent_head_hash: [0xBB; 32],
        vault_epoch: 3,
        key_version: 1,
        item_count: 1,
        merkle_root: expected_root,
        updated_at_unix: 1_798_000_001,
    };
    let signed_forked3 =
        safe_crypto::vault_head::sign_vault_head(&vault_signer, forked_head3).unwrap();
    let fork_err = vault
        .sync_vault_with_head(
            session.user_id,
            session.organization_id,
            Some(2),
            Some(signed_forked3),
            Some(id_mqv1_hex.clone()),
            vec![],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        fork_err,
        safe_infra::repositories::RepoError::Conflict(_)
    ));

    // Read-only vault state endpoint data exposes the persisted signed head/items.
    let read_only_state = vault
        .get_vault_state(session.user_id, session.organization_id)
        .await
        .unwrap();
    assert_eq!(read_only_state.server_epoch, 2);
    assert_eq!(read_only_state.items.len(), 1);
    assert_eq!(
        read_only_state.identity_mqv1_hex.as_deref(),
        Some(id_mqv1_hex.as_str())
    );
    assert_eq!(
        read_only_state.signed_vault_head.as_ref().unwrap().head,
        head2
    );

    // Rollback to epoch 1 or silent identity key swap MUST fail with 409 Conflict!
    let mut head1 = head2.clone();
    head1.vault_epoch = 1;
    let signed_head1 = safe_crypto::vault_head::sign_vault_head(&vault_signer, head1).unwrap();
    assert!(matches!(
        vault
            .sync_vault_with_head(
                session.user_id,
                session.organization_id,
                Some(2),
                Some(signed_head1),
                None,
                vec![],
            )
            .await,
        Err(safe_infra::repositories::RepoError::Conflict(_))
    ));
    let rogue_signer = safe_crypto::ms_pqv::HybridSigner::generate(
        safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
    )
    .unwrap();
    let mut head3 = head2.clone();
    head3.vault_epoch = 3;
    head3.parent_head_hash = head2.head_hash();
    let rogue_head3 =
        safe_crypto::vault_head::sign_vault_head(&rogue_signer, head3.clone()).unwrap();
    assert!(matches!(
        vault
            .sync_vault_with_head(
                session.user_id,
                session.organization_id,
                Some(2),
                Some(rogue_head3),
                Some(hex::encode(rogue_signer.verification_blob())),
                vec![],
            )
            .await,
        Err(safe_infra::repositories::RepoError::Conflict(_))
    ));

    // Tampered Merkle root MUST be rejected (no head persisted, items rolled back).
    let mut tampered_head = head2.clone();
    tampered_head.vault_epoch = 3;
    tampered_head.parent_head_hash = head2.head_hash();
    tampered_head.merkle_root = [0xCD; 32];
    let tampered_signed =
        safe_crypto::vault_head::sign_vault_head(&vault_signer, tampered_head).unwrap();
    assert!(matches!(
        vault
            .sync_vault_with_head(
                session.user_id,
                session.organization_id,
                Some(2),
                Some(tampered_signed),
                None,
                vec![],
            )
            .await,
        Err(safe_infra::repositories::RepoError::Validation(_))
    ));

    // A same-epoch signature with mutated vault_id MUST be rejected as Conflict.
    let mut mutated_vault_head = head3.clone();
    mutated_vault_head.vault_id = uuid::Uuid::new_v4();
    let mutated_vault_signed =
        safe_crypto::vault_head::sign_vault_head(&vault_signer, mutated_vault_head).unwrap();
    assert!(matches!(
        vault
            .sync_vault_with_head(
                session.user_id,
                session.organization_id,
                Some(2),
                Some(mutated_vault_signed),
                None,
                vec![],
            )
            .await,
        Err(safe_infra::repositories::RepoError::Conflict(_))
    ));

    // Omitting signed_vault_head after identity pinning MUST be rejected.
    assert!(matches!(
        vault
            .sync_vault_checked(session.user_id, session.organization_id, Some(2), vec![])
            .await,
        Err(safe_infra::repositories::RepoError::Validation(_))
    ));

    // A client that recovers from a stale anchor by reading /vault/state can
    // advance cleanly from the verified persisted epoch.
    let recovered_state = vault
        .get_vault_state(session.user_id, session.organization_id)
        .await
        .unwrap();
    assert_eq!(recovered_state.server_epoch, 2);
    let mut head4 = head2.clone();
    head4.vault_epoch = 4;
    head4.parent_head_hash = recovered_state
        .signed_vault_head
        .as_ref()
        .unwrap()
        .head
        .head_hash();
    head4.updated_at_unix = 1_798_000_100;
    let signed_head4 =
        safe_crypto::vault_head::sign_vault_head(&vault_signer, head4.clone()).unwrap();
    let recovered = vault
        .sync_vault_with_head(
            session.user_id,
            session.organization_id,
            Some(recovered_state.server_epoch),
            Some(signed_head4),
            None,
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(recovered.server_epoch, 4);
    assert_eq!(recovered.signed_vault_head.as_ref().unwrap().head, head4);

    // Digital Legacy zero-plaintext-share, duplicate-heir/index validation & revoked-plan enforcement
    let legacy = safe_infra::repositories::LegacyRepository::new(db.clone());
    let heir = safe_infra::repositories::LegacyHeirInput {
        email: "heir@mulverse.com".to_string(),
        name: "Heir One".to_string(),
        share_index: 1,
        role: "primary".to_string(),
    };
    let dup_email_heir = safe_infra::repositories::LegacyHeirInput {
        email: "HEIR@mulverse.com ".to_string(),
        name: "Heir Dup".to_string(),
        share_index: 2,
        role: "secondary".to_string(),
    };
    assert!(
        legacy
            .setup_plan(
                session.user_id,
                session.organization_id,
                "dual_heir".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone(), dup_email_heir],
            )
            .await
            .is_err()
    );
    let bad_index_heir = safe_infra::repositories::LegacyHeirInput {
        email: "heir2@mulverse.com".to_string(),
        name: "Heir Two".to_string(),
        share_index: 4,
        role: "secondary".to_string(),
    };
    assert!(
        legacy
            .setup_plan(
                session.user_id,
                session.organization_id,
                "dual_heir".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone(), bad_index_heir],
            )
            .await
            .is_err()
    );
    assert!(
        legacy
            .setup_plan(
                session.user_id,
                session.organization_id,
                "single_digital".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                Some("MVL1-3-secret".to_string()),
                60,
                72,
                vec![heir.clone()],
            )
            .await
            .is_err()
    );
    assert!(
        legacy
            .setup_plan(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                Some("MSPQV-SH1-ABCD".to_string()),
                60,
                72,
                vec![heir.clone()],
            )
            .await
            .is_err()
    );
    // Creating a legacy plan without a signed manifest must be rejected.
    assert!(matches!(
        legacy
            .setup_plan(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
            )
            .await,
        Err(safe_infra::repositories::RepoError::Validation(_))
    ));

    // Create a valid signed manifest plan (using the pinned vault_signer), then revoke it.
    let revocable_plan_id = uuid::Uuid::new_v4();
    let revocable_manifest = safe_crypto::legacy::LegacyPolicyManifest {
        plan_id: revocable_plan_id,
        org_id: session.organization_id,
        owner_user_id: session.user_id,
        threshold: 2,
        total_shares: 3,
        policy_version: 1,
        silence_days: 60,
        grace_hours: 72,
        revoked: false,
        share_commitments: [[1u8; 32], [2u8; 32], [3u8; 32]],
        heir_rids: vec![],
    };
    let revocable_signed =
        safe_crypto::legacy::sign_legacy_manifest(&vault_signer, revocable_manifest).unwrap();
    let plan = legacy
        .setup_plan_with_manifest(
            session.user_id,
            session.organization_id,
            "single_paper".to_string(),
            "wrapped".to_string(),
            "nonce".to_string(),
            None,
            60,
            72,
            vec![heir],
            Some(serde_json::to_string(&revocable_signed.manifest).unwrap()),
            Some(revocable_signed.mqg1_signature_hex),
        )
        .await
        .unwrap();
    legacy.revoke_plan(session.user_id, &plan.id).await.unwrap();
    let heir_session = auth
        .register("heir@mulverse.com", "HeirPass!2026", "Heir One", "Heir Org")
        .await
        .unwrap();
    assert!(matches!(
        legacy.claim_share(heir_session.user_id, &plan.id).await,
        Err(safe_infra::repositories::RepoError::Unauthorized(_))
    ));

    // Foreign key cascade: deleting organization cascades to memberships, sessions, vault_items
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "DELETE FROM organizations WHERE id = $1",
        vec![session.organization_id.to_string().into()],
    ))
    .await
    .unwrap();

    let remaining_vault = vault_items::Entity::find()
        .filter(vault_items::Column::UserId.eq(session.user_id.to_string()))
        .one(&db)
        .await
        .unwrap();
    assert!(remaining_vault.is_none());
}

#[tokio::test]
async fn legacy_signed_manifest_and_owner_identity_binding_work() {
    use safe_crypto::legacy::{LegacyPolicyManifest, sign_legacy_manifest};
    use safe_crypto::vault_head::{VaultStateHead, sign_vault_head};
    use safe_infra::repositories::{LegacyHeirInput, LegacyRepository, RepoError};
    use uuid::Uuid;

    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db.clone(), "test-secret-legacy-manifest".to_string());
    let vault = VaultRepository::new(db.clone());
    let legacy = LegacyRepository::new(db.clone());

    let session = auth
        .register(
            "legacy-owner@mulverse.com",
            "StrongPass!2026",
            "Legacy Owner",
            "Legacy Org",
        )
        .await
        .unwrap();
    let heir_session = auth
        .register(
            "legacy-heir@mulverse.com",
            "HeirPass!2026",
            "Legacy Heir",
            "Heir Org",
        )
        .await
        .unwrap();

    let owner_signer = safe_crypto::ms_pqv::HybridSigner::generate(
        safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
    )
    .unwrap();
    let rogue_signer = safe_crypto::ms_pqv::HybridSigner::generate(
        safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
    )
    .unwrap();
    let owner_identity_hex = hex::encode(owner_signer.verification_blob());

    let heir = LegacyHeirInput {
        email: "legacy-heir@mulverse.com".to_string(),
        name: "Legacy Heir".to_string(),
        share_index: 1,
        role: "primary".to_string(),
    };
    let make_manifest = |plan_id: Uuid, org_id: Uuid, policy_version: u32| LegacyPolicyManifest {
        plan_id,
        org_id,
        owner_user_id: session.user_id,
        threshold: 2,
        total_shares: 3,
        policy_version,
        silence_days: 60,
        grace_hours: 72,
        revoked: false,
        share_commitments: [[1u8; 32], [2u8; 32], [3u8; 32]],
        heir_rids: vec![],
    };

    // Signed manifest REQUIRES a pinned vault identity; cannot bootstrap from an unpinned owner.
    let unpinned_manifest = make_manifest(Uuid::new_v4(), session.organization_id, 1);
    let unpinned_signed = sign_legacy_manifest(&owner_signer, unpinned_manifest).unwrap();
    let unpinned_json = serde_json::to_string(&unpinned_signed.manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(unpinned_json),
                Some(unpinned_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Validation(_))
    ));

    // Pin vault identity via a signed vault head (epoch 1).
    let vault_id = Uuid::new_v4();
    let empty_root = safe_crypto::vault_head::compute_vault_merkle_root(&[]);
    let head1 = VaultStateHead {
        org_id: session.organization_id,
        user_id: session.user_id,
        vault_id,
        device_id: Uuid::new_v4(),
        parent_head_hash: [0u8; 32],
        vault_epoch: 1,
        key_version: 1,
        item_count: 0,
        merkle_root: empty_root,
        updated_at_unix: 1_798_000_000,
    };
    let signed_head1 = sign_vault_head(&owner_signer, head1).unwrap();
    vault
        .sync_vault_with_head(
            session.user_id,
            session.organization_id,
            None,
            Some(signed_head1),
            Some(owner_identity_hex.clone()),
            vec![],
        )
        .await
        .unwrap();

    // Valid signed manifest accepted with pinned identity and matching plan metadata.
    let plan_id = Uuid::new_v4();
    let manifest = make_manifest(plan_id, session.organization_id, 1);
    let signed = sign_legacy_manifest(&owner_signer, manifest.clone()).unwrap();
    let manifest_json = serde_json::to_string(&signed.manifest).unwrap();
    let valid_sig = signed.mqg1_signature_hex.clone();
    let plan = legacy
        .setup_plan_with_manifest(
            session.user_id,
            session.organization_id,
            "single_paper".to_string(),
            "wrapped".to_string(),
            "nonce".to_string(),
            None,
            60,
            72,
            vec![heir.clone()],
            Some(manifest_json.clone()),
            Some(valid_sig.clone()),
        )
        .await
        .unwrap();
    assert_eq!(plan.id, plan_id.to_string());
    assert_eq!(plan.key_version, 1);
    assert!(plan.manifest_json.is_some());
    assert!(plan.manifest_mqg1.is_some());

    // Mismatched org in signed manifest is rejected before persistence.
    let bad_org_manifest = make_manifest(Uuid::new_v4(), Uuid::new_v4(), 2);
    let bad_org_signed = sign_legacy_manifest(&owner_signer, bad_org_manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&bad_org_signed.manifest).unwrap()),
                Some(bad_org_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Validation(_))
    ));

    // Manifest signed by a different (rogue) identity is rejected against the pinned owner key.
    let forged_manifest = make_manifest(Uuid::new_v4(), session.organization_id, 2);
    let forged_signed = sign_legacy_manifest(&rogue_signer, forged_manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&forged_signed.manifest).unwrap()),
                Some(forged_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Validation(_))
    ));

    // Supplying a conflicting identity explicitly is rejected with Conflict.
    let mismatch_manifest = make_manifest(Uuid::new_v4(), session.organization_id, 2);
    let mismatch_signed = sign_legacy_manifest(&owner_signer, mismatch_manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest_and_identity(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&mismatch_signed.manifest).unwrap()),
                Some(mismatch_signed.mqg1_signature_hex),
                Some(hex::encode(rogue_signer.verification_blob())),
            )
            .await,
        Err(RepoError::Conflict(_))
    ));

    // Policy version must advance to the next plan key_version (2 after active v1).
    let stale_manifest = make_manifest(plan_id, session.organization_id, 1);
    let stale_signed = sign_legacy_manifest(&owner_signer, stale_manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&stale_signed.manifest).unwrap()),
                Some(stale_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Conflict(_))
    ));

    // Reusing an existing plan_id is rejected with Conflict.
    let duplicate_plan_manifest = make_manifest(plan_id, session.organization_id, 2);
    let duplicate_plan_signed =
        sign_legacy_manifest(&owner_signer, duplicate_plan_manifest).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&duplicate_plan_signed.manifest).unwrap()),
                Some(duplicate_plan_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Conflict(_))
    ));

    // Substituting a validly signed manifest for a different plan is rejected
    // because the stored manifest must match the plan row parameters exactly.
    let swapped_manifest = make_manifest(Uuid::new_v4(), session.organization_id, 1);
    let swapped_signed = sign_legacy_manifest(&owner_signer, swapped_manifest).unwrap();
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET manifest_json = $1, manifest_mqg1 = $2 WHERE id = $3",
        vec![
            serde_json::to_string(&swapped_signed.manifest)
                .unwrap()
                .into(),
            swapped_signed.mqg1_signature_hex.into(),
            plan_id.to_string().into(),
        ],
    ))
    .await
    .unwrap();
    assert!(matches!(
        legacy
            .request_unlock(heir_session.user_id, &plan_id.to_string())
            .await,
        Err(RepoError::Internal(_))
    ));

    // Restore the original valid manifest, then verify signature tampering also fails closed.
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET manifest_json = $1, manifest_mqg1 = $2 WHERE id = $3",
        vec![
            manifest_json.into(),
            valid_sig.into(),
            plan_id.to_string().into(),
        ],
    ))
    .await
    .unwrap();
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET manifest_mqg1 = $1 WHERE id = $2",
        vec!["00".into(), plan_id.to_string().into()],
    ))
    .await
    .unwrap();
    assert!(matches!(
        legacy
            .request_unlock(heir_session.user_id, &plan_id.to_string())
            .await,
        Err(RepoError::Internal(_))
    ));

    // Stripping both manifest fields in DB must also fail closed (no (None, None) bypass).
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET manifest_json = NULL, manifest_mqg1 = NULL WHERE id = $1",
        vec![plan_id.to_string().into()],
    ))
    .await
    .unwrap();
    assert!(matches!(
        legacy
            .request_unlock(heir_session.user_id, &plan_id.to_string())
            .await,
        Err(RepoError::Internal(_))
    ));

    // Revoking the v1 plan must NOT reset policy_version back to 1; next plan must be v2.
    legacy
        .revoke_plan(session.user_id, &plan_id.to_string())
        .await
        .unwrap();
    let reset_attempt = make_manifest(Uuid::new_v4(), session.organization_id, 1);
    let reset_signed = sign_legacy_manifest(&owner_signer, reset_attempt).unwrap();
    assert!(matches!(
        legacy
            .setup_plan_with_manifest(
                session.user_id,
                session.organization_id,
                "single_paper".to_string(),
                "wrapped".to_string(),
                "nonce".to_string(),
                None,
                60,
                72,
                vec![heir.clone()],
                Some(serde_json::to_string(&reset_signed.manifest).unwrap()),
                Some(reset_signed.mqg1_signature_hex),
            )
            .await,
        Err(RepoError::Conflict(_))
    ));

    let v2_plan_id = Uuid::new_v4();
    let v2_manifest = make_manifest(v2_plan_id, session.organization_id, 2);
    let v2_signed = sign_legacy_manifest(&owner_signer, v2_manifest).unwrap();
    let v2_plan = legacy
        .setup_plan_with_manifest(
            session.user_id,
            session.organization_id,
            "single_paper".to_string(),
            "wrapped".to_string(),
            "nonce".to_string(),
            None,
            60,
            72,
            vec![heir],
            Some(serde_json::to_string(&v2_signed.manifest).unwrap()),
            Some(v2_signed.mqg1_signature_hex),
        )
        .await
        .unwrap();
    assert_eq!(v2_plan.key_version, 2);
}

#[tokio::test]
async fn email_otp_and_organization_switching_work() {
    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db, "test-secret-otp".to_string());

    let (challenge, code) = auth.issue_email_code("user@mulverse.com").await.unwrap();
    assert!(challenge.sent);
    assert!(challenge.dev_code.is_none());

    let session = auth
        .verify_email_code("user@mulverse.com", &code, Some("Ali"), Some("SecOrg"))
        .await
        .unwrap();
    assert_eq!(session.role, "owner");

    let second_org = auth
        .create_organization(session.user_id, "Second Team")
        .await
        .unwrap();
    assert_ne!(second_org.organization_id, session.organization_id);

    let orgs = auth.list_user_organizations(session.user_id).await.unwrap();
    assert_eq!(orgs.len(), 2);

    let switched = auth
        .switch_organization(session.user_id, session.organization_id)
        .await
        .unwrap();
    assert_eq!(switched.organization_id, session.organization_id);
}

#[tokio::test]
async fn two_fa_and_sessions_work() {
    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db, "test-jwt-secret".to_string());

    let (challenge, code) = auth.issue_email_code("sec@mulverse.com").await.unwrap();
    assert!(challenge.dev_code.is_none());
    let s1 = auth
        .verify_email_code("sec@mulverse.com", &code, Some("Sec"), Some("SecOrg"))
        .await
        .unwrap();
    let s2 = auth
        .switch_organization(s1.user_id, s1.organization_id)
        .await
        .unwrap();

    assert!(!auth.get_2fa_status(s1.user_id).await.unwrap());
    let (secret, uri) = auth.setup_2fa(s1.user_id).await.unwrap();
    assert!(!secret.is_empty());
    assert!(uri.starts_with("otpauth://totp/"));

    let sessions = auth
        .list_sessions(s1.user_id, uuid::Uuid::nil())
        .await
        .unwrap();
    assert_eq!(sessions.len(), 2);

    let keep_sid = uuid::Uuid::parse_str(&sessions[0].id).unwrap();
    let revoked = auth
        .revoke_other_sessions(s1.user_id, keep_sid)
        .await
        .unwrap();
    assert_eq!(revoked, 1);

    let remaining = auth.list_sessions(s1.user_id, keep_sid).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].is_current);
    let _ = s2;
}

#[tokio::test]
async fn vault_cas_rejects_equal_version_overwrite_and_scopes_org() {
    use chrono::Utc;
    use safe_infra::repositories::{RepoError, VaultItemRecord, VaultRepository};

    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db.clone(), "test-jwt-cas".to_string());
    let vault = VaultRepository::new(db.clone());

    let session = auth
        .register("cas@mulverse.com", "StrongPass!2026", "Cas User", "OrgA")
        .await
        .unwrap();
    let other_org = auth
        .create_organization(session.user_id, "OrgB")
        .await
        .unwrap();

    let item_v1 = VaultItemRecord {
        id: "item-cas-1".into(),
        kind: "password".into(),
        ciphertext: "MQN1:AAAA".into(),
        nonce: "mqpv-embedded".into(),
        version: 1,
        deleted: false,
        updated_at: Utc::now(),
    };
    vault
        .sync_vault(
            session.user_id,
            session.organization_id,
            vec![item_v1.clone()],
        )
        .await
        .unwrap();

    // Idempotent retry with identical payload at same version succeeds.
    vault
        .sync_vault(
            session.user_id,
            session.organization_id,
            vec![item_v1.clone()],
        )
        .await
        .unwrap();

    // Mutated payload at equal version MUST fail with Conflict (CAS 409).
    let mut mutated = item_v1.clone();
    mutated.ciphertext = "MQN1:BBBB".into();
    assert!(matches!(
        vault
            .sync_vault(session.user_id, session.organization_id, vec![mutated])
            .await,
        Err(RepoError::Conflict(_))
    ));

    // Items from OrgA MUST NOT leak when querying OrgB.
    let other_state = vault
        .get_vault_state(session.user_id, other_org.organization_id)
        .await
        .unwrap();
    assert!(other_state.items.is_empty());
    assert!(other_state.signed_vault_head.is_none());
}

#[tokio::test]
async fn legacy_enforces_grace_period_quorum_and_atomic_revocation() {
    use chrono::{Duration, Utc};
    use safe_crypto::legacy::{LegacyPolicyManifest, sign_legacy_manifest};
    use safe_crypto::vault_head::{VaultStateHead, sign_vault_head};
    use safe_infra::entities::legacy_unlock_requests;
    use safe_infra::repositories::{LegacyHeirInput, LegacyRepository, RepoError};
    use sea_orm::Statement;
    use uuid::Uuid;

    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db.clone(), "test-jwt-legacy-grace".to_string());
    let vault = VaultRepository::new(db.clone());
    let legacy = LegacyRepository::new(db.clone());

    let owner = auth
        .register(
            "grace-owner@mulverse.com",
            "StrongPass!2026",
            "Owner",
            "GOrg",
        )
        .await
        .unwrap();
    let heir1 = auth
        .register(
            "grace-heir1@mulverse.com",
            "HeirPass!2026",
            "Heir 1",
            "HOrg1",
        )
        .await
        .unwrap();
    let heir2 = auth
        .register(
            "grace-heir2@mulverse.com",
            "HeirPass!2026",
            "Heir 2",
            "HOrg2",
        )
        .await
        .unwrap();

    let owner_signer = safe_crypto::ms_pqv::HybridSigner::generate(
        safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
    )
    .unwrap();
    let vault_id = Uuid::new_v4();
    let head = VaultStateHead {
        org_id: owner.organization_id,
        user_id: owner.user_id,
        vault_id,
        device_id: Uuid::new_v4(),
        parent_head_hash: [0u8; 32],
        vault_epoch: 1,
        key_version: 1,
        item_count: 0,
        merkle_root: safe_crypto::vault_head::compute_vault_merkle_root(&[]),
        updated_at_unix: Utc::now().timestamp().max(0) as u64,
    };
    let signed_head = sign_vault_head(&owner_signer, head).unwrap();
    vault
        .sync_vault_with_head(
            owner.user_id,
            owner.organization_id,
            Some(0),
            Some(signed_head),
            Some(hex::encode(owner_signer.verification_blob())),
            vec![],
        )
        .await
        .unwrap();

    let plan_id = Uuid::new_v4();
    let manifest = LegacyPolicyManifest {
        plan_id,
        org_id: owner.organization_id,
        owner_user_id: owner.user_id,
        threshold: 2,
        total_shares: 3,
        policy_version: 1,
        silence_days: 30,
        grace_hours: 48,
        revoked: false,
        share_commitments: [[1u8; 32], [2u8; 32], [3u8; 32]],
        heir_rids: vec![],
    };
    let signed = sign_legacy_manifest(&owner_signer, manifest).unwrap();
    legacy
        .setup_plan_with_manifest(
            owner.user_id,
            owner.organization_id,
            "dual_heir".into(),
            "wrapped-vmk".into(),
            "nonce".into(),
            None,
            30,
            48,
            vec![
                LegacyHeirInput {
                    email: "grace-heir1@mulverse.com".into(),
                    name: "Heir 1".into(),
                    share_index: 1,
                    role: "primary".into(),
                },
                LegacyHeirInput {
                    email: "grace-heir2@mulverse.com".into(),
                    name: "Heir 2".into(),
                    share_index: 2,
                    role: "secondary".into(),
                },
            ],
            Some(serde_json::to_string(&signed.manifest).unwrap()),
            Some(signed.mqg1_signature_hex),
        )
        .await
        .unwrap();

    // 1. Even after owner silence exceeds silence_days, request_unlock MUST stay pending
    // and enforce grace_hours without returning wrapped_vmk.
    let silent_ts = (Utc::now() - Duration::days(45)).to_rfc3339();
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET last_owner_heartbeat_at = $1 WHERE id = $2",
        vec![silent_ts.into(), plan_id.to_string().into()],
    ))
    .await
    .unwrap();
    let req_res = legacy
        .request_unlock(heir1.user_id, &plan_id.to_string())
        .await
        .unwrap();
    assert_eq!(req_res.status, "pending");
    assert!(req_res.wrapped_vmk.is_none());
    let early_claim = legacy
        .claim_share(heir1.user_id, &plan_id.to_string())
        .await
        .unwrap();
    assert_eq!(early_claim.status, "pending");
    assert!(early_claim.wrapped_vmk.is_none());

    // 2. Active-owner dual_heir mode requires 2 distinct authorized heirs even after grace elapses.
    let active_ts = Utc::now().to_rfc3339();
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_plans SET last_owner_heartbeat_at = $1 WHERE id = $2",
        vec![active_ts.into(), plan_id.to_string().into()],
    ))
    .await
    .unwrap();
    let past_unlock = (Utc::now() - Duration::hours(1)).to_rfc3339();
    db.execute(Statement::from_sql_and_values(
        db.get_database_backend(),
        "UPDATE legacy_unlock_requests SET owner_was_active = 1, unlock_at = $1 WHERE plan_id = $2",
        vec![past_unlock.into(), plan_id.to_string().into()],
    ))
    .await
    .unwrap();

    // Only 1 heir requested -> MUST stay pending.
    let single_claim = legacy
        .claim_share(heir1.user_id, &plan_id.to_string())
        .await
        .unwrap();
    assert_eq!(single_claim.status, "pending");
    assert!(single_claim.wrapped_vmk.is_none());

    // Second authorized heir joins -> quorum met, claim approves & returns wrapped_vmk.
    let _req2 = legacy
        .request_unlock(heir2.user_id, &plan_id.to_string())
        .await
        .unwrap();
    let quorum_claim = legacy
        .claim_share(heir1.user_id, &plan_id.to_string())
        .await
        .unwrap();
    assert_eq!(quorum_claim.status, "approved");
    assert_eq!(quorum_claim.wrapped_vmk.as_deref(), Some("wrapped-vmk"));

    // 3. Revoking the plan atomically flips BOTH pending AND approved requests to rejected.
    legacy
        .revoke_plan(owner.user_id, &plan_id.to_string())
        .await
        .unwrap();
    let reqs = legacy_unlock_requests::Entity::find()
        .filter(legacy_unlock_requests::Column::PlanId.eq(plan_id.to_string()))
        .all(&db)
        .await
        .unwrap();
    assert!(reqs.iter().all(|r| r.status == "rejected"));
    assert!(matches!(
        legacy
            .claim_share(heir1.user_id, &plan_id.to_string())
            .await,
        Err(RepoError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn argon2id_password_upgrade_and_salted_otp_hashes_work() {
    use safe_infra::entities::{email_otp_challenges, users};
    use safe_infra::repositories::AuthRepository;
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter, QueryOrder,
    };

    let db = connect_database("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    let auth = AuthRepository::new(db.clone(), "test-secret-argon2id-upgrade-123456".into());

    // 1. New registrations use Argon2id PHC strings, never bcrypt.
    let reg = auth
        .register(
            "argon@mulverse.com",
            "StrongPass!2027",
            "Argon User",
            "ArgonOrg",
        )
        .await
        .unwrap();
    let user = users::Entity::find_by_id(reg.user_id.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(
        user.password_hash.starts_with("$argon2id$v=19$"),
        "expected argon2id hash, got: {}",
        user.password_hash
    );
    assert!(
        auth.login("argon@mulverse.com", "StrongPass!2027")
            .await
            .is_ok()
    );
    assert!(
        auth.login("argon@mulverse.com", "WrongPassword!")
            .await
            .is_err()
    );

    // 2. Legacy bcrypt hash logs in AND transparently upgrades to Argon2id.
    let legacy_bcrypt = bcrypt::hash("LegacyPass!2027", bcrypt::DEFAULT_COST).unwrap();
    assert!(legacy_bcrypt.starts_with("$2"));
    let mut active: users::ActiveModel = user.into();
    active.password_hash = Set(legacy_bcrypt);
    active.update(&db).await.unwrap();

    assert!(
        auth.login("argon@mulverse.com", "LegacyPass!2027")
            .await
            .is_ok()
    );
    let upgraded_user = users::Entity::find_by_id(reg.user_id.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(
        upgraded_user.password_hash.starts_with("$argon2id$v=19$"),
        "expected transparent upgrade to argon2id, got: {}",
        upgraded_user.password_hash
    );

    // 3. OTP challenges use salted v2 hashes and verify cleanly.
    let (_ch1, code1) = auth.issue_email_code("argon@mulverse.com").await.unwrap();
    let (_ch2, _code2) = auth.issue_email_code("argon@mulverse.com").await.unwrap();
    let rows = email_otp_challenges::Entity::find()
        .filter(email_otp_challenges::Column::Email.eq("argon@mulverse.com"))
        .order_by_asc(email_otp_challenges::Column::CreatedAt)
        .all(&db)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].code_hash.starts_with("v2:"));
    assert!(rows[1].code_hash.starts_with("v2:"));
    assert_ne!(rows[0].code_hash, rows[1].code_hash);
    // Latest challenge matches code2; mark it consumed? No, just verify code1 fails or re-issue once.
    let (_ch3, code3) = auth.issue_email_code("argon@mulverse.com").await.unwrap();
    assert_ne!(code1, "");
    assert!(
        auth.verify_email_code("argon@mulverse.com", &code3, None, None)
            .await
            .is_ok()
    );
}
