use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use safe_server::{build_router_with_origins, resolve_cors_origins_from, state::AppState};
use tower::ServiceExt;

fn origin_values(origins: &[axum::http::HeaderValue]) -> Vec<&str> {
    origins
        .iter()
        .filter_map(|origin| origin.to_str().ok())
        .collect()
}

#[test]
fn cors_origins_default_safely_and_reject_wildcards() {
    let dev_origins = resolve_cors_origins_from(None, false);
    let dev = origin_values(&dev_origins);
    assert!(dev.contains(&"http://localhost:4173"));
    assert!(dev.contains(&"tauri://localhost"));
    assert!(!dev.contains(&"*"));

    assert!(resolve_cors_origins_from(None, true).is_empty());
    assert!(resolve_cors_origins_from(Some("*"), true).is_empty());
    assert!(resolve_cors_origins_from(Some("https://*.example.com"), true).is_empty());
    assert!(
        resolve_cors_origins_from(Some("*"), false)
            .iter()
            .all(|origin| origin != "*")
    );

    let configured_origins = resolve_cors_origins_from(
        Some(" https://app.mulverse.example/ , https://admin.mulverse.example "),
        true,
    );
    let configured = origin_values(&configured_origins);
    assert_eq!(
        configured,
        vec![
            "https://app.mulverse.example",
            "https://admin.mulverse.example"
        ]
    );
}

#[tokio::test]
async fn cors_allows_listed_origin_blocks_unlisted_and_handles_preflight() {
    let state = AppState::from_env().await;
    let allowed = "https://app.mulverse.example";
    let blocked = "https://evil.example";
    let router = build_router_with_origins(state.clone(), vec![allowed.parse().unwrap()]);

    let response = router
        .clone()
        .oneshot(
            Request::get("/health")
                .header(header::ORIGIN, allowed)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some(allowed)
    );

    let response = router
        .clone()
        .oneshot(
            Request::get("/health")
                .header(header::ORIGIN, blocked)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/api/v1/auth/login")
                .header(header::ORIGIN, allowed)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, content-type",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(response.status().is_success());
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some(allowed)
    );
    let methods = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_METHODS)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_uppercase();
    assert!(methods.contains("POST"), "allow-methods: {methods}");
    let headers = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_lowercase();
    assert!(
        headers.contains("authorization"),
        "allow-headers: {headers}"
    );
    assert!(headers.contains("content-type"), "allow-headers: {headers}");

    let response = router
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/api/v1/auth/login")
                .header(header::ORIGIN, blocked)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    let release_router = build_router_with_origins(state, resolve_cors_origins_from(None, true));
    let response = release_router
        .oneshot(
            Request::get("/health")
                .header(header::ORIGIN, "http://localhost:4173")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}
