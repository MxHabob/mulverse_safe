use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::Request,
};
use safe_server::{access::Monitoring, api::desktop_defense_routes};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

fn credential(key: char, role: Value) -> Value {
    json!({"sha256":hex::encode(Sha256::digest(key.to_string().repeat(48))),"role":role})
}
fn config(device: Uuid) -> Vec<u8> {
    serde_json::to_vec(&json!([
        {"organization_id":Uuid::new_v4(),"retention_days":7,"policy_version":3,"auto_isolate":true,"credentials":[
            credential('a',json!("reader")),credential('g',json!("gateway")),credential('e',json!({"endpoint":device}))
        ]},
        {"organization_id":Uuid::new_v4(),"retention_days":1,"policy_version":1,"credentials":[
            credential('b',json!("reader")),credential('z',json!("gateway"))
        ]}
    ])).unwrap()
}

async fn app(data: &[u8], url: &str) -> Router {
    let monitor = Monitoring::load(data, url).await.unwrap();
    desktop_defense_routes::router().layer(Extension(Some(Arc::new(monitor))))
}
async fn call(router: &Router, key: char, path: &str, body: Option<Value>) -> (u16, Value) {
    let request = Request::builder()
        .uri(format!("/desktop/{path}"))
        .method(if body.is_some() { "POST" } else { "GET" })
        .header(
            "authorization",
            format!("Bearer {}", key.to_string().repeat(48)),
        )
        .header("content-type", "application/json")
        .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
fn finding(device: Uuid, correlation: Uuid, kind: &str) -> Value {
    json!({"event_id":Uuid::new_v4(),"payload":{"finding":{
        "device_id":device,"correlation_id":correlation,"kind":kind,"observed_at":chrono::Utc::now()
    }}})
}
#[tokio::test]
async fn scoped_correlation_is_atomic_and_replay_safe() {
    let device = Uuid::new_v4();
    let correlation = Uuid::new_v4();
    let router = app(&config(device), "sqlite::memory:").await;
    let record = finding(device, correlation, "confirmed_malicious_connection");
    assert_eq!(call(&router, 'x', "incidents", None).await.0, 401);
    assert_eq!(call(&router, 'e', "incidents", None).await.0, 403);
    assert_eq!(
        call(&router, 'a', "events", Some(record.clone())).await.0,
        403
    );
    let (first, second) = tokio::join!(
        call(&router, 'g', "events", Some(record.clone())),
        call(&router, 'g', "events", Some(record.clone()))
    );
    assert_eq!((first.0, second.0), (200, 200));
    assert_ne!(first.1["duplicate"], second.1["duplicate"]);
    assert_eq!(
        call(&router, 'b', "incidents", None).await,
        (200, json!([]))
    );
    assert_eq!(
        call(&router, 'z', "events", Some(record.clone())).await.1["duplicate"],
        false
    );
    let mut conflict = record.clone();
    conflict["payload"]["finding"]["kind"] = json!("suspicious_connection");
    assert_eq!(call(&router, 'g', "events", Some(conflict)).await.0, 409);
    let mut other = finding(
        Uuid::new_v4(),
        correlation,
        "confirmed_malicious_connection",
    );
    assert_eq!(
        call(&router, 'g', "events", Some(other.clone())).await.0,
        409
    );
    assert_eq!(
        call(&router, 'e', "events", Some(other.clone())).await.0,
        422
    );
    other["payload"]["finding"]["device_id"] = json!(device);
    assert_eq!(call(&router, 'e', "events", Some(other)).await.0, 200);
    let (_, rows) = call(&router, 'a', "incidents", None).await;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    let assessment = &rows[0]["assessment"];
    assert_eq!(assessment["sensors"], json!(["gateway", "endpoint"]));
    assert_eq!(assessment["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(assessment["recommendation"], "block_destination");
    let execution = finding(device, correlation, "malicious_execution");
    assert_eq!(
        call(&router, 'g', "events", Some(execution.clone()))
            .await
            .0,
        422
    );
    assert_eq!(call(&router, 'e', "events", Some(execution)).await.0, 200);
    let (_, rows) = call(&router, 'a', "incidents", None).await;
    assert_eq!(rows[0]["assessment"]["recommendation"], "isolate_device");
    assert_eq!(rows[0]["status"], "open");
    assert_eq!(rows[0]["severity"], "critical");
    assert_eq!(
        call(&router, 'b', "incidents", None).await.1[0]["severity"],
        "high"
    );
}
#[tokio::test]
async fn persistence_and_late_device_reports() {
    let device = Uuid::new_v4();
    let configuration = config(device);
    let path = std::env::temp_dir().join(format!("safe-{}.db", Uuid::new_v4()));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let router = app(&configuration, &url).await;
    let report = |days: i64| {
        json!({"event_id":Uuid::new_v4(),"payload":{"device":{
            "id":device,"hostname":format!("host-{days}"),"ip_address":"192.0.2.1","mac_address":"00:11:22:33:44:55",
            "risk_score":21,"last_seen_at":chrono::Utc::now()-chrono::Duration::days(days)
        }}})
    };
    for (days, expected) in [(0, 200), (2, 200), (8, 422), (-1, 422)] {
        assert_eq!(
            call(&router, 'e', "events", Some(report(days))).await.0,
            expected
        );
    }
    drop(router);
    let reopened = app(&configuration, &url).await;
    let (_, devices) = call(&reopened, 'a', "devices", None).await;
    assert_eq!(devices[0]["hostname"], "host-0");
    assert_eq!(call(&reopened, 'b', "devices", None).await.1, json!([]));
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
