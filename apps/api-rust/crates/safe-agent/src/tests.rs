use super::*;
use ed25519_dalek::{Signer, SigningKey};

#[derive(Default)]
struct Mock {
    armed: bool,
    installs: u32,
    fail: bool,
}
impl Firewall for Mock {
    fn healthy(&self) -> bool {
        self.armed
    }
    fn install(&mut self, _: &Command) -> Result<(), ()> {
        self.installs += 1;
        self.armed = true;
        if self.fail { Err(()) } else { Ok(()) }
    }
    fn clear(&mut self) -> Result<(), ()> {
        self.armed = false;
        Ok(())
    }
}
fn fixture() -> (Agent<Mock>, DevicePolicy) {
    let key = SigningKey::from_bytes(&[7; 32]);
    let trust = Trust {
        organization: Uuid::new_v4(),
        device: Uuid::new_v4(),
        public_key: key.verifying_key(),
        management: "192.0.2.1".parse().unwrap(),
        allow_isolation: true,
        minimum_version: 2,
    };
    let now = Utc::now();
    let policy = DevicePolicy {
        organization_id: trust.organization,
        device_id: trust.device,
        version: 2,
        nonce: Uuid::new_v4(),
        issued_at: now,
        command: Some(Command {
            id: Uuid::new_v4(),
            incident_id: Uuid::new_v4(),
            action: Action::Isolate,
            destination_ip: None,
            requested_by: None,
            policy_version: 2,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(120),
        }),
    };
    (
        Agent {
            trust,
            firewall: Mock::default(),
            enforce: true,
            ack: None,
            active: None,
        },
        policy,
    )
}
fn signed(p: &DevicePolicy) -> SignedPolicy {
    let key = SigningKey::from_bytes(&[7; 32]);
    SignedPolicy {
        policy: serde_json::from_value(serde_json::to_value(p).unwrap()).unwrap(),
        signature: hex::encode(key.sign(&p.signing_bytes()).to_bytes()),
    }
}
fn apply(agent: &mut Agent<Mock>, p: &DevicePolicy, tick: Instant) -> Result<(), ()> {
    agent.apply(signed(p), p.nonce, p.issued_at, tick)
}
#[test]
fn repeated_sync_cannot_extend_monotonic_deadline() {
    let (mut a, mut p) = fixture();
    let start = Instant::now();
    apply(&mut a, &p, start).unwrap();
    assert!(a.firewall.armed);
    p.nonce = Uuid::new_v4();
    apply(&mut a, &p, start + Duration::from_secs(50)).unwrap();
    assert_eq!(a.firewall.installs, 1);
    a.expire(p.issued_at, start + Duration::from_secs(120))
        .unwrap();
    assert!(!a.firewall.armed);
    assert!(a.ack.is_none());
}
#[test]
fn release_and_signed_empty_state_restore_connectivity() {
    let (mut a, mut p) = fixture();
    let tick = Instant::now();
    apply(&mut a, &p, tick).unwrap();
    let cmd = p.command.as_mut().unwrap();
    cmd.action = Action::Release;
    cmd.id = Uuid::new_v4();
    apply(&mut a, &p, tick).unwrap();
    assert!(!a.firewall.armed);
    assert_eq!(a.ack.unwrap().outcome, Outcome::Released);
    let (mut a, mut p) = fixture();
    apply(&mut a, &p, tick).unwrap();
    p.command = None;
    apply(&mut a, &p, tick).unwrap();
    assert!(!a.firewall.armed);
}
#[test]
fn rejects_tampering_wrong_scope_nonce_downgrade_and_time() {
    let (mut a, mut p) = fixture();
    let tick = Instant::now();
    let mut changed = signed(&p);
    changed.policy.command.as_mut().unwrap().action = Action::Release;
    assert!(a.apply(changed, p.nonce, p.issued_at, tick).is_err());
    assert!(
        a.apply(signed(&p), Uuid::new_v4(), p.issued_at, tick)
            .is_err()
    );
    assert!(
        a.apply(
            signed(&p),
            p.nonce,
            p.issued_at + chrono::Duration::seconds(35),
            tick
        )
        .is_err()
    );
    p.version = 1;
    assert!(apply(&mut a, &p, tick).is_err());
    p.version = 2;
    p.device_id = Uuid::new_v4();
    assert!(apply(&mut a, &p, tick).is_err());
    p.device_id = a.trust.device;
    p.organization_id = Uuid::new_v4();
    assert!(apply(&mut a, &p, tick).is_err());
    assert_eq!(a.firewall.installs, 0);
}
#[test]
fn rejects_management_ip_loopback_and_unbounded_commands() {
    let (mut a, mut p) = fixture();
    let tick = Instant::now();
    for ip in [
        "192.0.2.1",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::ffff:192.0.2.1",
        "not-an-ip",
    ] {
        let cmd = p.command.as_mut().unwrap();
        cmd.action = Action::BlockIp;
        cmd.destination_ip = Some(ip.into());
        apply(&mut a, &p, tick).unwrap();
        assert_eq!(a.ack.as_ref().unwrap().outcome, Outcome::Rejected);
    }
    for seconds in [0, 301] {
        let cmd = p.command.as_mut().unwrap();
        cmd.destination_ip = Some("192.0.2.30".into());
        cmd.expires_at = p.issued_at + chrono::Duration::seconds(seconds);
        apply(&mut a, &p, tick).unwrap();
        assert_eq!(a.ack.as_ref().unwrap().outcome, Outcome::Rejected);
    }
    assert_eq!(a.firewall.installs, 0);
}
#[test]
fn simulation_opt_out_and_partial_installation_are_not_success() {
    let (mut a, p) = fixture();
    let tick = Instant::now();
    a.enforce = false;
    apply(&mut a, &p, tick).unwrap();
    assert_eq!(a.ack.as_ref().unwrap().outcome, Outcome::Simulated);
    a.enforce = true;
    a.trust.allow_isolation = false;
    apply(&mut a, &p, tick).unwrap();
    assert_eq!(a.ack.as_ref().unwrap().outcome, Outcome::Rejected);
    assert_eq!(a.firewall.installs, 0);
    a.trust.allow_isolation = true;
    a.firewall.fail = true;
    apply(&mut a, &p, tick).unwrap();
    assert_eq!(a.ack.as_ref().unwrap().outcome, Outcome::Failed);
    assert!(!a.firewall.armed);
}
#[test]
fn remote_plaintext_mismatched_ip_and_insecure_live_config_fail() {
    let mut cfg = Config {
        organization_id: Uuid::new_v4(),
        device_id: Uuid::new_v4(),
        endpoint_key: "x".repeat(48),
        policy_public_key: String::new(),
        minimum_policy_version: 2,
        api_url: "http://192.0.2.1".into(),
        management_ip: "192.0.2.1".parse().unwrap(),
        enforce: false,
        detection: None,
        allow_isolation: false,
        eve_log_path: None,
    };
    assert!(cfg.endpoint().is_err());
    cfg.api_url = "https://192.0.2.2".into();
    assert!(cfg.endpoint().is_err());
    cfg.api_url = "https://api.example".into();
    assert!(cfg.endpoint().is_ok());
    cfg.api_url = "http://127.0.0.1:8018".into();
    cfg.management_ip = "127.0.0.1".parse().unwrap();
    assert!(cfg.endpoint().is_ok());
    cfg.enforce = true;
    assert!(cfg.endpoint().is_err());
}
