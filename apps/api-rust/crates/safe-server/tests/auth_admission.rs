use std::sync::Arc;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use safe_crypto::admission::Argon2AdmissionGate;
use safe_server::{build_router, state::AppState};
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn auth_routes_return_429_when_argon2_admission_gate_is_saturated() {
    let mut state = AppState::from_env().await;
    state.kdf_admission = Arc::new(Argon2AdmissionGate::new(1, 0));

    // Saturate the single concurrent slot (queue capacity = 0).
    let held_permit = state.kdf_admission.acquire().await.unwrap();
    let app = build_router(state.clone());

    let login_req = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "email": "nobody@mulverse.com",
                "password": "SomePassword!123"
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body_bytes = to_bytes(resp.into_body(), 8192).await.unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body["code"], "kdf_busy");

    let verify_req = Request::post("/api/v1/auth/email/verify-code")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "email": "nobody@mulverse.com",
                "code": "000000"
            })
            .to_string(),
        ))
        .unwrap();
    let verify_resp = app.clone().oneshot(verify_req).await.unwrap();
    assert_eq!(verify_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Releasing the permit allows requests through again.
    drop(held_permit);
    let login_req_after = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "email": "nobody@mulverse.com",
                "password": "SomePassword!123"
            })
            .to_string(),
        ))
        .unwrap();
    let resp_after = app.oneshot(login_req_after).await.unwrap();
    assert_eq!(resp_after.status(), StatusCode::UNAUTHORIZED);
}
