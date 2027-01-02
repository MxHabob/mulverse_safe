use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use safe_server::{api::mobile_shield_routes, state::AppState};
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use tower::ServiceExt;

static TEST_STATE: OnceCell<AppState> = OnceCell::const_new();

async fn test_state() -> AppState {
    TEST_STATE
        .get_or_init(|| async { AppState::from_env().await })
        .await
        .clone()
}

async fn post(path: &str, body: Value) -> (u16, Value) {
    let router: Router = mobile_shield_routes::router().with_state(test_state().await);
    let response = router
        .oneshot(
            Request::post(format!("/mobile/{path}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let data = to_bytes(response.into_body(), 8192).await.unwrap();
    (status, serde_json::from_slice(&data).unwrap_or(Value::Null))
}
async fn get(path: &str) -> (u16, Value) {
    let router: Router = mobile_shield_routes::router().with_state(test_state().await);
    let response = router
        .oneshot(
            Request::get(format!("/mobile/{path}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let data = to_bytes(response.into_body(), 65_536).await.unwrap();
    (status, serde_json::from_slice(&data).unwrap_or(Value::Null))
}

#[tokio::test]
async fn same_decisions_as_the_offline_client() {
    let cases: Vec<(String, String, Vec<String>, u8)> =
        serde_json::from_str(include_str!("review-cases.json")).unwrap();
    for (text, verdict, indicators, score) in cases {
        let (status, response) = post(
            "scam/analyze",
            json!({"content":text,"channel":"message","consent":true}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(response["verdict"], verdict, "{text}");
        assert_eq!(response["indicators"], json!(indicators), "{text}");
        assert_eq!(response["risk_score"], score);
        assert_eq!(
            response["action"],
            if verdict == "high_risk" {
                "do_not_proceed"
            } else {
                "verify_independently"
            }
        );
        assert!(!response.to_string().contains(&text));
    }
}
#[tokio::test]
async fn consent_is_required_for_each_submission() {
    let body = json!({"url":"https://example.org/private","consent":true});
    let (status, result) = post("links/check", body).await;
    assert_eq!(status, 200);
    assert_eq!(result["verdict"], "inconclusive");
    assert!(!result.to_string().contains("private"));
    assert_eq!(
        post(
            "links/check",
            json!({"url":"https://example.org","consent":false})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        post("links/check", json!({"url":"https://example.org"}))
            .await
            .0,
        422
    );
    assert_eq!(
        post("links/check", json!({"url":"not a link","consent":true}))
            .await
            .0,
        422
    );
    for input in [" ".into(), "a".repeat(8193)] {
        assert_eq!(
            post(
                "scam/analyze",
                json!({"content":input,"channel":"qr","consent":true})
            )
            .await
            .0,
            422
        );
    }
}

#[tokio::test]
async fn latest_rules_are_mqg1_signed_and_verifiable() {
    let (status, bundle) = get("rules/latest").await;
    assert_eq!(status, 200);

    let sig_hex = bundle["signature_mqg1"]
        .as_str()
        .expect("missing signature_mqg1");
    assert!(
        sig_hex.to_ascii_lowercase().starts_with("4d514731"),
        "expected MQG1 magic prefix"
    );
    let vkey_hex = bundle["verification_key_mqv1"]
        .as_str()
        .expect("missing verification_key_mqv1");
    let rules_json = bundle["rules_json"].as_str().expect("missing rules_json");
    let public_key_id = bundle["public_key_id"]
        .as_str()
        .expect("missing public_key_id");

    let vkey = hex::decode(vkey_hex).expect("bad vkey hex");
    let sig = hex::decode(sig_hex).expect("bad sig hex");
    let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
    let meta = safe_crypto::signing_domains::verify_mobile_rules_bundle(
        &vkey,
        &sig,
        rules_json.as_bytes(),
        now_unix,
        Some(1),
        &safe_crypto::ms_pqv::LocalPolicy::standard(),
    )
    .expect("MQG1 verification failed");

    assert_eq!(hex::encode(meta.key_id), public_key_id.to_ascii_lowercase());
    assert!(meta.counter.is_some_and(|c| c >= 1));
}

#[tokio::test]
async fn feedback_validates_and_records() {
    let (ok_status, ok_body) = post(
        "feedback",
        json!({
            "target_id": "scan-hash-001",
            "verdict": "Confirm_Threat",
            "notes": "Verified phishing SMS"
        }),
    )
    .await;
    assert_eq!(ok_status, 200);
    assert_eq!(ok_body["accepted"], true);
    assert!(ok_body["id"].as_str().is_some_and(|s| !s.is_empty()));

    assert_eq!(
        post(
            "feedback",
            json!({"target_id": "   ", "verdict": "false_positive"})
        )
        .await
        .0,
        422
    );
    assert_eq!(
        post(
            "feedback",
            json!({"target_id": "scan-002", "verdict": "unknown_verdict"})
        )
        .await
        .0,
        422
    );
    assert_eq!(
        post(
            "feedback",
            json!({
                "target_id": "scan-003",
                "verdict": "false_positive",
                "notes": "x".repeat(2049)
            })
        )
        .await
        .0,
        422
    );
}

#[test]
fn schemas_match_monorepo_source() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let pairs = [
        (
            "review-rules.json",
            include_str!("../../safe-app/src/review-rules.json"),
            manifest_dir.join("../../../packages/schemas/src/review-rules.json"),
        ),
        (
            "review-cases.json",
            include_str!("review-cases.json"),
            manifest_dir.join("../../../packages/schemas/src/review-cases.json"),
        ),
    ];

    for (name, embedded, monorepo_path) in pairs {
        if monorepo_path.exists() {
            let expected = std::fs::read_to_string(&monorepo_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", monorepo_path.display()));
            assert_eq!(
                embedded,
                expected,
                "{name} in apps/api-rust has drifted from {}; keep them in sync",
                monorepo_path.display()
            );
        }
    }
}
