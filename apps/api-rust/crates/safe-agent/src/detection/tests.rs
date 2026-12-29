use super::*;
use serde_json::json;
fn config() -> Config {
    let mut cfg: Config = serde_json::from_str(include_str!("../../agent.example.json")).unwrap();
    cfg.detection = Some(
        serde_json::from_value(json!({
            "malicious_sha256":["ab".repeat(32)],
            "malicious_ips":["192.0.2.9","2001:db8::10"],
            "protected_files":[r"C:\Private\config.ini"]
        }))
        .unwrap(),
    );
    cfg
}

fn record(code: u32, guid: Uuid, at: DateTime<Utc>) -> String {
    format!(
        r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
        <Provider Name="Microsoft-Windows-Sysmon"/><EventID>{code}</EventID>
        <EventRecordID>{code}</EventRecordID><TimeCreated SystemTime="{}"/>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
        <EventData><Data Name="ProcessGuid">{{{guid}}}</Data><Data Name="ProcessId">77</Data>
        <Data Name="CommandLine">sensitive</Data><Data Name="Initiated">true</Data>
        <Data Name="TargetFilename">c:\PRIVATE\config.ini</Data>
        <Data Name="DestinationIp">192.0.2.9</Data><Data Name="Hashes">SHA1=00,SHA256={}</Data>
        </EventData></Event>"#,
        at.to_rfc3339(),
        "AB".repeat(32)
    )
}

fn finding(event: TelemetryEvent) -> Finding {
    let Observation::Finding(f) = event.payload else {
        panic!()
    };
    f
}

#[test]
fn only_same_process_instance_links_execution_and_connection() {
    let now = Utc::now();
    let guid = Uuid::new_v4();
    let mut engine = Engine::new(&config()).unwrap();
    let network = record(3, guid, now);
    let linked = finding(engine.observe(&network, now).unwrap().unwrap());
    assert_eq!(linked.kind, EvidenceKind::ConfirmedMaliciousConnection);
    assert!(engine.observe(&network, now).unwrap().is_none());
    let execution = finding(engine.observe(&record(1, guid, now), now).unwrap().unwrap());
    assert_eq!(execution.kind, EvidenceKind::MaliciousExecution);
    assert_eq!(execution.correlation_id, linked.correlation_id);
    let reused = finding(
        engine
            .observe(&record(1, Uuid::new_v4(), now), now)
            .unwrap()
            .unwrap(),
    );
    assert_ne!(reused.correlation_id, linked.correlation_id);
    let other = finding(
        engine
            .observe(
                &network
                    .replace("192.0.2.9", "2001:db8::10")
                    .replace("<EventRecordID>3", "<EventRecordID>4"),
                now,
            )
            .unwrap()
            .unwrap(),
    );
    assert_ne!(other.correlation_id, linked.correlation_id);
}

#[test]
fn file_events_are_private_separate_and_replay_stable() {
    let now = Utc::now();
    let guid = Uuid::new_v4();
    let mut engine = Engine::new(&config()).unwrap();
    let exe = finding(engine.observe(&record(1, guid, now), now).unwrap().unwrap());
    for code in [11, 15, 23, 26, 29] {
        let xml = record(code, guid, now).replace("Hashes", "Unused");
        let event = engine.observe(&xml, now).unwrap().unwrap();
        let serialized = serde_json::to_string(&event).unwrap();
        for secret in ["PRIVATE", "config.ini", "sensitive", &guid.to_string()] {
            assert!(!serialized.contains(secret));
        }
        let replay = Engine::new(&config())
            .unwrap()
            .observe(&xml, now)
            .unwrap()
            .unwrap();
        assert_eq!(event.event_id, replay.event_id);
        let f = finding(event);
        assert_eq!(f.kind, EvidenceKind::ProtectedFileChange);
        assert_ne!(f.correlation_id, exe.correlation_id);
        assert_eq!(
            finding(
                engine
                    .observe(&record(code, guid, now), now)
                    .unwrap()
                    .unwrap()
            )
            .kind,
            EvidenceKind::FileHashMatch
        );
    }
}

#[test]
fn unrelated_inbound_stale_or_untrusted_events_cannot_escalate() {
    let now = Utc::now();
    let guid = Uuid::new_v4();
    let mut engine = Engine::new(&config()).unwrap();
    for xml in [
        record(1, guid, now).replace("SHA256=", "MD5="),
        record(1, guid, now).replace("AB", "BC"),
        record(3, guid, now).replace("true", "false"),
        record(3, guid, now).replace("192.0.2.9", "192.0.2.8"),
        record(11, guid, now)
            .replace("Hashes", "Other")
            .replace("config.ini", "config.ini.tmp"),
        record(1, guid, now - chrono::Duration::minutes(11)),
    ] {
        assert!(engine.observe(&xml, now).unwrap().is_none());
    }
    assert_eq!(engine.health.missing_hashes, 1);
    for xml in [
        record(1, Uuid::nil(), now),
        record(1, guid, now).replace("Sysmon", "Other"),
        record(3, guid, now + chrono::Duration::minutes(1)),
        record(1, guid, now).replace("SHA256=", "SHA256=00,SHA256="),
        "x".repeat(MAX_XML + 1),
        "<Event/>".to_string(),
    ] {
        assert!(engine.observe(&xml, now).is_err());
    }
}

#[test]
fn invalid_indicators_are_rejected_before_start() {
    for value in [
        json!({}),
        json!({"malicious_sha256":["ab"]}),
        json!({"malicious_ips":["192.0.2.5"]}),
        json!({"malicious_ips":["127.0.0.1"]}),
        json!({"protected_files":[r"C:\Users\..\file"]}),
        json!({"protected_files":[r"\\share\file"]}),
    ] {
        let mut cfg = config();
        cfg.detection = Some(serde_json::from_value(value).unwrap());
        assert!(Engine::new(&cfg).is_err());
    }
}
