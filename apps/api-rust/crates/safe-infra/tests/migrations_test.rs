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
    let head2 = safe_crypto::vault_head::VaultStateHead {
        org_id: session.organization_id,
        user_id: session.user_id,
        vault_id,
        vault_epoch: 2,
        key_version: 1,
        item_count: 1,
        merkle_root: [0xAB; 32],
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
    let mut head3 = head2;
    head3.vault_epoch = 3;
    let rogue_head3 = safe_crypto::vault_head::sign_vault_head(&rogue_signer, head3).unwrap();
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
    let plan = legacy
        .setup_plan(
            session.user_id,
            session.organization_id,
            "single_paper".to_string(),
            "wrapped".to_string(),
            "nonce".to_string(),
            None,
            60,
            72,
            vec![heir],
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
async fn email_otp_and_organization_switching_work() {
    let db = connect_database("sqlite::memory:").await.unwrap();
    let auth = AuthRepository::new(db, "test-secret-otp".to_string());

    let challenge = auth.request_email_code("user@mulverse.com").await.unwrap();
    assert!(challenge.sent);
    let code = challenge.dev_code.unwrap();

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

    let challenge = auth.request_email_code("sec@mulverse.com").await.unwrap();
    let code = challenge.dev_code.unwrap();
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
