use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use safe_server::{build_router, state::AppState};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_test_state() -> AppState {
    let temp_dir = std::env::temp_dir().join(format!("safe-lic-auth-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let db_path = temp_dir.join("test.db");
    unsafe {
        std::env::set_var("SAFE_DATA_DIR", &temp_dir);
        std::env::set_var(
            "DATABASE_URL",
            format!("sqlite://{}?mode=rwc", db_path.display()),
        );
        std::env::set_var("SAFE_SERVER_MODE", "saas");
    }
    AppState::from_env().await
}

async fn issue_token_for(state: &AppState, email: &str, org_name: &str) -> (String, Uuid, Uuid) {
    let (_, code) = state.auth.issue_email_code(email).await.unwrap();
    let session = state
        .auth
        .verify_email_code(email, &code, Some("Test User"), Some(org_name))
        .await
        .unwrap();
    (
        session.access_token,
        session.user_id,
        session.organization_id,
    )
}

#[tokio::test]
async fn license_and_entitlement_routes_require_auth_and_admin_role() {
    let state = setup_test_state().await;
    let app = build_router(state.clone());

    // 1. All license and entitlement endpoints must reject unauthenticated callers with 401.
    for (method, uri, body) in [
        ("GET", "/api/v1/license/state", None),
        (
            "POST",
            "/api/v1/license/activate",
            Some(json!({ "product_key": "SAFE-TEST" })),
        ),
        ("POST", "/api/v1/license/refresh", Some(json!({}))),
        ("POST", "/api/v1/license/deactivate", None),
        ("GET", "/api/v1/entitlements", None),
    ] {
        let mut builder = Request::builder().method(method).uri(uri);
        let req = if let Some(payload) = body {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::from(payload.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
    }

    // 2. Owner can read state/entitlements (org_id matches token, not nil).
    let (owner_token, owner_id, org_id) =
        issue_token_for(&state, "owner-lic@mulverse.com", "LicOrg").await;

    let req = Request::get("/api/v1/license/state")
        .header("authorization", format!("Bearer {owner_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::get("/api/v1/entitlements")
        .header("authorization", format!("Bearer {owner_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 16_384).await.unwrap();
    let payload: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        payload["organization_id"].as_str(),
        Some(org_id.to_string().as_str())
    );
    assert_ne!(
        payload["organization_id"].as_str(),
        Some(Uuid::nil().to_string().as_str())
    );

    // 3. Owner cannot target a different organization_id on activate or refresh.
    let other_org = Uuid::new_v4();
    for (uri, body) in [
        (
            "/api/v1/license/activate",
            json!({ "product_key": "SAFE-TEST", "organization_id": other_org }),
        ),
        (
            "/api/v1/license/refresh",
            json!({ "organization_id": other_org }),
        ),
    ] {
        let req = Request::post(uri)
            .header("authorization", format!("Bearer {owner_token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "cross-org {uri}");
    }

    // 4. Non-admin member can read state/entitlements (200) but gets 403 on mutations.
    let (_, member_code) = state
        .auth
        .issue_email_code("member-lic@mulverse.com")
        .await
        .unwrap();
    let _member_own = state
        .auth
        .verify_email_code(
            "member-lic@mulverse.com",
            &member_code,
            Some("Member"),
            Some("MemberPersonal"),
        )
        .await
        .unwrap();
    state
        .auth
        .add_organization_member(org_id, owner_id, "member-lic@mulverse.com", "viewer")
        .await
        .unwrap();
    let member_session = state
        .auth
        .switch_organization(_member_own.user_id, org_id)
        .await
        .unwrap();
    let member_token = member_session.access_token;

    let req = Request::get("/api/v1/license/state")
        .header("authorization", format!("Bearer {member_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );

    let req = Request::get("/api/v1/entitlements")
        .header("authorization", format!("Bearer {member_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );

    for (uri, body) in [
        (
            "/api/v1/license/activate",
            Some(json!({ "product_key": "SAFE-TEST" })),
        ),
        ("/api/v1/license/refresh", Some(json!({}))),
        ("/api/v1/license/deactivate", None),
    ] {
        let mut builder =
            Request::post(uri).header("authorization", format!("Bearer {member_token}"));
        let req = if let Some(b) = body {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::from(b.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "member mutation {uri}"
        );
    }
}
