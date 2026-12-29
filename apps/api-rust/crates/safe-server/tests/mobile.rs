use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use safe_server::{api::mobile_shield_routes, state::AppState};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn post(path: &str, body: Value) -> (u16, Value) {
    let router: Router = mobile_shield_routes::router().with_state(AppState::from_env().await);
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
#[tokio::test]
async fn same_decisions_as_the_offline_client() {
    let cases: Vec<(String, String, Vec<String>, u8)> = serde_json::from_str(include_str!(
        "../../../../../packages/schemas/src/review-cases.json"
    ))
    .unwrap();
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
