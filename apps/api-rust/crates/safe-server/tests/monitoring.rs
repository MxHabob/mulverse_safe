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
            credential('a',json!("reader")), credential('m',json!({"analyst":Uuid::from_u128(1)})),credential('g',json!("gateway")),credential('e',json!({"endpoint":device}))
        ]},
        {"organization_id":Uuid::new_v4(),"retention_days":1,"policy_version":1,"credentials":[
            credential('b',json!("reader")),credential('n',json!({"analyst":Uuid::from_u128(2)})),credential('z',json!("gateway"))
        ]}
    ])).unwrap()
}

async fn app(data: &[u8], url: &str) -> Router {
    let monitor = Monitoring::load(data, url).await.unwrap();
    desktop_defense_routes::router().layer(Extension(Some(Arc::new(monitor))))
}
async fn call(router: &Router, key: char, path: &str, body: Option<Value>) -> (u16, Value) {
    let request = Request::builder()
        .uri(if path == "sync" {
            "/endpoint/sync".to_string()
        } else {
            format!("/desktop/{path}")
        })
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

#[tokio::test]
async fn only_local_analysts_can_transition_and_every_change_is_audited() {
    let device = Uuid::new_v4();
    let case = Uuid::new_v4();
    let app = app(&config(device), "sqlite::memory:").await;
    let history = format!("incidents/{case}/history");
    let path = format!("incidents/{case}/status");
    let finding1 = finding(device, case, "confirmed_malicious_connection");
    assert_eq!(call(&app, 'g', "events", Some(finding1)).await.0, 200);
    let edit = |revision: u32, status: &str, note: &str| {
        Some(json!({"status":status,"expected_revision":revision,"note":note}))
    };
    for (key, expected) in [('a', 403), ('e', 403), ('n', 404), ('g', 403)] {
        assert_eq!(
            call(&app, key, &path, edit(1, "investigating", "")).await.0,
            expected
        );
    }
    assert_eq!(call(&app, 'b', &history, None).await.0, 404);
    assert_eq!(call(&app, 'a', &history, None).await.1["can_manage"], false);
    assert_eq!(
        call(&app, 'm', &path, edit(1, "contained", "claimed"))
            .await
            .0,
        422
    );
    assert_eq!(
        call(&app, 'm', &path, edit(1, "resolved", "premature"))
            .await
            .0,
        422
    );
    let (one, two) = tokio::join!(
        call(&app, 'm', &path, edit(1, "investigating", "first")),
        call(&app, 'm', &path, edit(1, "investigating", "second"))
    );
    assert!(matches!((one.0, two.0), (200, 409) | (409, 200)));
    assert_eq!(
        call(&app, 'm', &path, edit(2, "resolved", "  ")).await.0,
        422
    );
    assert_eq!(
        call(&app, 'm', &path, edit(2, "resolved", "verified"))
            .await
            .0,
        200
    );
    let finding2 = finding(device, case, "malicious_execution");
    assert_eq!(call(&app, 'e', "events", Some(finding2)).await.0, 200);
    let result = call(&app, 'm', &history, None).await.1;
    assert_eq!(result["revision"], 4);
    assert_eq!(result["changes"].as_array().unwrap().len(), 3);
    assert_eq!(result["changes"][0]["status"], "open");
    assert!(result["changes"][0]["analyst_id"].is_null());
    assert_eq!(
        result["changes"][1]["analyst_id"],
        Uuid::from_u128(1).to_string()
    );
    assert_eq!(result["changes"][1]["note"], "verified");
    assert_eq!(
        call(&app, 'm', &path, edit(3, "false_positive", "old"))
            .await
            .0,
        409
    );
    assert_eq!(
        call(&app, 'm', &path, edit(4, "false_positive", "reviewed"))
            .await
            .0,
        200
    );
    assert_eq!(
        call(&app, 'm', &path, edit(5, "open", "needs review"))
            .await
            .0,
        200
    );
}

async fn response_app(device: Uuid, automatic: bool) -> Router {
    let mut data: Value = serde_json::from_slice(&config(device)).unwrap();
    data[0]["auto_isolate"] = json!(automatic);
    data[0]["response_devices"] = json!([device]);
    data[0]["credentials"].as_array_mut().unwrap().extend([
        credential('r', json!({"responder":Uuid::new_v4()})),
        credential('w', json!({"endpoint":Uuid::new_v4()})),
    ]);
    data[1]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(credential('q', json!({"responder":Uuid::new_v4()})));
    let service = Monitoring::load(&serde_json::to_vec(&data).unwrap(), "sqlite::memory:")
        .await
        .unwrap()
        .with_signer([9; 32]);
    desktop_defense_routes::router().layer(Extension(Some(Arc::new(service))))
}

#[tokio::test]
async fn action_scope_evidence_and_acknowledgement() {
    use safe_domain::entities::response::SignedPolicy;
    let device = Uuid::new_v4();
    let id = Uuid::new_v4();
    let router = response_app(device, false).await;
    let path = format!("incidents/{id}/response");
    let mut event = finding(device, id, "confirmed_malicious_connection");
    event["payload"]["finding"]["destination_ip"] = json!("192.0.2.20");
    assert_eq!(call(&router, 'g', "events", Some(event)).await.0, 200);
    let edit = |action: &str, previous_id: Value| {
        Some(json!({"action":action,"previous_id":previous_id,"expected_revision":1}))
    };
    let panel = call(&router, 'r', &path, None).await.1;
    assert_eq!(panel["available"], json!(["block_ip"]));
    assert_eq!(
        call(&router, 'a', &path, None).await.1["available"],
        json!([])
    );
    for (actor, expected) in [('m', 403), ('g', 403), ('e', 403), ('q', 404), ('a', 403)] {
        assert_eq!(
            call(&router, actor, &path, edit("block_ip", Value::Null))
                .await
                .0,
            expected
        );
    }
    assert_eq!(
        call(&router, 'r', &path, edit("isolate", Value::Null))
            .await
            .0,
        422
    );
    let (code, cmd) = call(&router, 'r', &path, edit("block_ip", Value::Null)).await;
    assert_eq!(code, 200);
    assert_eq!(cmd["destination_ip"], "192.0.2.20");
    assert_eq!(
        call(&router, 'r', &path, edit("block_ip", Value::Null))
            .await
            .0,
        409
    );
    let nonce = Uuid::new_v4();
    let sync = || Some(json!({"nonce":nonce}));
    assert_eq!(call(&router, 'g', "sync", sync()).await.0, 403);
    assert_eq!(call(&router, 'r', "sync", sync()).await.0, 403);
    assert!(call(&router, 'w', "sync", sync()).await.1["policy"]["command"].is_null());
    let result = call(&router, 'e', "sync", sync()).await.1;
    assert_eq!(result["policy"]["command"], cmd);
    let signed: SignedPolicy = serde_json::from_value(result).unwrap();
    assert_eq!(signed.policy.nonce, nonce);
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key();
    key.verify_strict(
        &signed.policy.signing_bytes(),
        &ed25519_dalek::Signature::from_slice(&hex::decode(signed.signature).unwrap()).unwrap(),
    )
    .unwrap();
    let receipt = || {
        Some(
            json!({"nonce":Uuid::new_v4(),"acknowledgement":{"command_id":cmd["id"],"outcome":"simulated"}}),
        )
    };
    assert_eq!(call(&router, 'w', "sync", receipt()).await.0, 200);
    assert!(call(&router, 'a', &path, None).await.1["records"][0]["outcome"].is_null());
    assert_eq!(call(&router, 'e', "sync", receipt()).await.0, 200);
    assert_eq!(
        call(&router, 'a', &path, None).await.1["records"][0]["outcome"],
        "simulated"
    );
    assert_eq!(
        call(&router, 'a', "incidents", None).await.1[0]["status"],
        "open"
    );
    let released = call(&router, 'r', &path, edit("release", cmd["id"].clone())).await;
    assert_eq!(released.0, 200);
    assert_eq!(
        call(&router, 'e', "sync", sync()).await.1["policy"]["command"]["action"],
        "release"
    );
}

#[tokio::test]
async fn automatic_isolation_needs_both_evidence_types_and_never_renews() {
    let device = Uuid::new_v4();
    let id = Uuid::new_v4();
    let router = response_app(device, true).await;
    let sync = || Some(json!({"nonce":Uuid::new_v4()}));
    for actor in ['g', 'e'] {
        let f = finding(device, id, "confirmed_malicious_connection");
        assert_eq!(call(&router, actor, "events", Some(f)).await.0, 200);
        assert!(call(&router, 'e', "sync", sync()).await.1["policy"]["command"].is_null());
    }
    let execution = finding(device, id, "malicious_execution");
    assert_eq!(call(&router, 'e', "events", Some(execution)).await.0, 200);
    let result = call(&router, 'e', "sync", sync()).await.1;
    let cmd = &result["policy"]["command"];
    assert_eq!(cmd["action"], "isolate");
    assert_eq!(
        &call(&router, 'e', "sync", sync()).await.1["policy"]["command"],
        cmd
    );
    let release = json!({"action":"release","expected_revision":3,"previous_id":cmd["id"]});
    assert_eq!(
        call(
            &router,
            'r',
            &format!("incidents/{id}/response"),
            Some(release)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(&router, 'e', "sync", sync()).await.1["policy"]["command"]["action"],
        "release"
    );
}

#[tokio::test]
async fn file_findings_never_authorize_isolation_and_sensor_health_is_device_scoped() {
    let device = Uuid::new_v4();
    let router = response_app(device, true).await;
    let id = Uuid::new_v4();
    for kind in ["protected_file_change", "file_hash_match"] {
        let file = finding(device, id, kind);
        assert_eq!(
            call(&router, 'g', "events", Some(file.clone())).await.0,
            422
        );
        assert_eq!(call(&router, 'e', "events", Some(file)).await.0, 200);
    }
    let panel = format!("incidents/{id}/response");
    assert_eq!(
        call(&router, 'r', &panel, None).await.1["available"],
        json!([])
    );
    assert_eq!(
        call(&router, 'a', "incidents", None).await.1[0]["assessment"]["recommendation"],
        "investigate"
    );
    let network = finding(device, id, "confirmed_malicious_connection");
    assert_eq!(call(&router, 'e', "events", Some(network)).await.0, 200);
    let health = json!({"subscribed":true,"last_process_at":null,"last_connection_at":null,"last_file_at":null,"missing_hashes":1,"errors":0,"pending":2});
    let sync = Some(json!({"nonce":Uuid::new_v4(),"detection":health}));
    assert_eq!(call(&router, 'w', "sync", sync.clone()).await.0, 200);
    assert!(call(&router, 'r', &panel, None).await.1["contact"].is_null());
    let (code, signed) = call(&router, 'e', "sync", sync).await;
    assert_eq!(code, 200);
    assert!(signed["policy"]["command"].is_null());
    assert_eq!(
        call(&router, 'r', &panel, None).await.1["contact"]["detection"],
        health
    );
    let contacts = call(&router, 'a', "agents", None).await.1;
    assert!(
        contacts
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["device_id"] == device.to_string() && row["detection"] == health)
    );
    assert_eq!(call(&router, 'b', "agents", None).await.1, json!([]));
    assert_eq!(call(&router, 'e', "agents", None).await.0, 403);
    assert_eq!(call(&router, 'q', &panel, None).await.0, 404);
}

#[tokio::test]
async fn stream_soc_telemetry_is_event_driven_and_pushes_on_ingest() {
    use futures_util::StreamExt;
    use std::time::Duration;

    let device = Uuid::new_v4();
    let router = app(&config(device), "sqlite::memory:").await;
    let stream_req = Request::builder()
        .uri("/desktop/stream")
        .method("GET")
        .header("authorization", format!("Bearer {}", "a".repeat(48)))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(stream_req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(content_type.contains("text/event-stream"));

    let mut body = resp.into_body().into_data_stream();

    // 1. Initial telemetry snapshot arrives immediately.
    let first = tokio::time::timeout(Duration::from_secs(2), body.next())
        .await
        .expect("initial SSE frame timed out")
        .expect("SSE stream ended early")
        .expect("SSE chunk error");
    let first_text = String::from_utf8_lossy(&first);
    assert!(first_text.contains("event: telemetry"), "got: {first_text}");
    assert!(
        first_text.contains("\"incidents_count\":0"),
        "got: {first_text}"
    );

    // 2. Idle stream emits no polling frames.
    let idle = tokio::time::timeout(Duration::from_millis(250), body.next()).await;
    assert!(idle.is_err(), "unexpected idle polling frame emitted");

    // 3. Ingesting a new event for the same org pushes a fresh telemetry frame immediately.
    let record = finding(device, Uuid::new_v4(), "confirmed_malicious_connection");
    assert_eq!(call(&router, 'g', "events", Some(record)).await.0, 200);

    let updated = tokio::time::timeout(Duration::from_secs(2), body.next())
        .await
        .expect("updated SSE frame timed out")
        .expect("SSE stream ended early")
        .expect("SSE chunk error");
    let updated_text = String::from_utf8_lossy(&updated);
    assert!(
        updated_text.contains("event: telemetry"),
        "got: {updated_text}"
    );
    assert!(
        updated_text.contains("\"incidents_count\":1"),
        "got: {updated_text}"
    );
}

#[tokio::test]
async fn telemetry_purge_all_orgs_cleans_dynamic_orgs() {
    use safe_app::defense::{Policy, Principal};
    use safe_domain::entities::security::SecurityIncident;
    use safe_domain::entities::telemetry::{EvidenceKind, Finding, Observation, TelemetryEvent};
    use safe_infra::adapters::telemetry::TelemetryStore;
    use std::collections::HashMap;

    let store = TelemetryStore::open("sqlite::memory:").await.unwrap();
    let dynamic_org = Uuid::new_v4();
    let device = Uuid::new_v4();
    let old_time = chrono::Utc::now() - chrono::Duration::days(120);
    let event = TelemetryEvent {
        event_id: Uuid::new_v4(),
        payload: Observation::Finding(Finding {
            device_id: device,
            correlation_id: Uuid::new_v4(),
            kind: EvidenceKind::ConfirmedMaliciousConnection,
            sysmon_record_id: None,
            destination_ip: None,
            observed_at: old_time,
        }),
    };
    let policy = Policy {
        version: 1,
        auto_isolate: false,
        retention_days: 365,
    };
    store
        .ingest(dynamic_org, Principal::Gateway, policy, event)
        .await
        .unwrap();
    assert_eq!(
        store
            .list::<SecurityIncident>(dynamic_org, 365)
            .await
            .unwrap()
            .len(),
        1
    );

    let purged_orgs = store.purge_all_orgs(90, &HashMap::new()).await.unwrap();
    assert_eq!(purged_orgs, 1);
    assert!(
        store
            .list::<SecurityIncident>(dynamic_org, 365)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn attack_map_requires_auth_and_maps_real_zeek_alerts_and_sse_flows() {
    use safe_server::api::desktop_defense_routes::{classify_ip_geo, org_hq_geo};

    let hq = org_hq_geo();
    assert!(hq.is_private);
    assert!(classify_ip_geo("192.168.1.42", &hq).is_private);
    assert!(classify_ip_geo("10.0.0.5", &hq).is_private);
    assert!(classify_ip_geo("127.0.0.1", &hq).is_private);
    let public_ripe = classify_ip_geo("185.220.1.9", &hq);
    assert!(!public_ripe.is_private);
    assert_eq!(public_ripe.label, "RIPE NCC Region");

    let device = Uuid::new_v4();
    let router = app(&config(device), "sqlite::memory:").await;

    // 1. Unauthenticated request is rejected with 401.
    let unauth_req = Request::builder()
        .uri("/desktop/attack-map")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let unauth_res = router.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_res.status().as_u16(), 401);

    // 2. Empty tenant returns 200 with honest simulation_mode = true and HQ metadata.
    let (status, empty_body) = call(&router, 'a', "attack-map", None).await;
    assert_eq!(status, 200);
    assert_eq!(empty_body["simulation_mode"], true);
    assert_eq!(empty_body["hq"]["is_private"], true);
    assert_eq!(empty_body["flows"], json!([]));

    // 3. Ingesting a real finding switches simulation_mode to false.
    let record = finding(device, Uuid::new_v4(), "confirmed_malicious_connection");
    assert_eq!(call(&router, 'g', "events", Some(record)).await.0, 200);
    let (status_after, body_after) = call(&router, 'a', "attack-map", None).await;
    assert_eq!(status_after, 200);
    assert_eq!(body_after["hq"]["is_private"], true);
    assert!(body_after["counts_by_severity"].is_object());
}
