use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use safe_crypto::{
    ms_pqv::LocalPolicy,
    signing_domains::{PersistentVersionAnchor, verify_agent_policy},
};
use safe_domain::entities::response::*;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct Trust {
    pub organization: Uuid,
    pub device: Uuid,
    /// Legacy transition Ed25519 key (used ONLY when `hybrid_public_key_mqv1` is `None`).
    pub public_key: VerifyingKey,
    /// Mandatory `MS-PQV v1` `MQV1` hybrid verification key (`Ed25519 + ML-DSA-65/87`).
    /// When configured, Ed25519-only signatures are unconditionally rejected (no downgrade!).
    pub hybrid_public_key_mqv1: Option<Vec<u8>>,
    /// Persistent monotonic `minimum_version` anchor on disk so restarts cannot roll back policy.
    pub version_anchor: Option<PersistentVersionAnchor>,
    pub management: IpAddr,
    pub allow_isolation: bool,
    pub minimum_version: u32,
}

pub trait Firewall {
    fn install(&mut self, command: &Command) -> Result<(), ()>;
    fn healthy(&self) -> bool;
    fn clear(&mut self) -> Result<(), ()>;
}

pub struct Agent<F> {
    pub trust: Trust,
    pub firewall: F,
    pub enforce: bool,
    pub ack: Option<Acknowledgement>,
    pub active: Option<(Command, Instant)>,
}

impl<F: Firewall> Agent<F> {
    pub fn expire(&mut self, now: DateTime<Utc>, tick: Instant) -> Result<(), ()> {
        if self.active.as_ref().is_some_and(|(cmd, end)| {
            tick >= *end || now >= cmd.expires_at || !self.firewall.healthy()
        }) {
            self.firewall.clear()?;
            self.active = None;
            self.ack = None;
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        signed: SignedPolicy,
        nonce: Uuid,
        now: DateTime<Utc>,
        tick: Instant,
    ) -> Result<(), ()> {
        self.expire(now, tick)?;
        if nonce.is_nil() {
            return Err(());
        }
        let policy = signed.policy;
        let sig_bytes = hex::decode(&signed.signature).map_err(|_| ())?;
        let signing_payload = policy.signing_bytes();

        // Reload persisted minimum_version floor if configured so restarts cannot roll back
        if let Some(ref anchor) = self.trust.version_anchor {
            let persisted = anchor.load_or(self.trust.minimum_version).map_err(|_| ())?;
            self.trust.minimum_version = self.trust.minimum_version.max(persisted);
        }

        if let Some(ref mqv1) = self.trust.hybrid_public_key_mqv1 {
            // Mandatory MS-PQV v1 MQG1 hybrid verification — ZERO silent downgrade to Ed25519-only!
            let now_unix = now.timestamp().max(0) as u64;
            verify_agent_policy(
                mqv1,
                &sig_bytes,
                &signing_payload,
                *nonce.as_bytes(),
                self.trust.minimum_version,
                now_unix,
                30,
                &LocalPolicy::standard(),
            )
            .map_err(|_| ())?;
        } else {
            let signature = Signature::from_slice(&sig_bytes).map_err(|_| ())?;
            self.trust
                .public_key
                .verify_strict(&signing_payload, &signature)
                .map_err(|_| ())?;
        }

        if policy.organization_id != self.trust.organization
            || policy.device_id != self.trust.device
            || policy.nonce != nonce
            || policy.version < self.trust.minimum_version
            || (policy.issued_at - now).num_seconds().unsigned_abs() > 30
        {
            return Err(());
        }

        self.trust.minimum_version = policy.version;
        if let Some(ref anchor) = self.trust.version_anchor {
            anchor.advance(policy.version).map_err(|_| ())?;
        }

        let Some(cmd) = policy.command else {
            self.firewall.clear()?;
            self.active = None;
            self.ack = None;
            return Ok(());
        };
        let remaining = cmd.expires_at - now.max(policy.issued_at);
        let valid = cmd.policy_version == policy.version
            && !cmd.id.is_nil()
            && !cmd.incident_id.is_nil()
            && cmd.issued_at <= policy.issued_at
            && remaining > chrono::Duration::zero()
            && cmd.expires_at - cmd.issued_at <= chrono::Duration::seconds(MAX_LEASE_SECONDS)
            && match cmd.action {
                Action::Release => cmd.destination_ip.is_none(),
                Action::Isolate => self.trust.allow_isolation && cmd.destination_ip.is_none(),
                Action::BlockIp => cmd
                    .destination_ip
                    .as_deref()
                    .and_then(|ip| ip.parse().ok())
                    .is_some_and(|ip| eligible_destination(ip) && ip != self.trust.management),
            };
        let outcome = if !valid {
            Outcome::Rejected
        } else if !self.enforce {
            Outcome::Simulated
        } else if cmd.action == Action::Release {
            self.firewall.clear()?;
            self.active = None;
            Outcome::Released
        } else if self
            .active
            .as_ref()
            .is_some_and(|(existing, _)| *existing == cmd)
        {
            // Polling never restarts the monotonic recovery timer.
            Outcome::FiltersInstalled
        } else {
            self.firewall.clear()?;
            self.active = None;
            if self.firewall.install(&cmd).is_ok() && self.firewall.healthy() {
                self.active = Some((cmd.clone(), tick + remaining.to_std().map_err(|_| ())?));
                Outcome::FiltersInstalled
            } else {
                self.firewall.clear()?;
                Outcome::Failed
            }
        };
        self.ack = Some(Acknowledgement {
            command_id: cmd.id,
            outcome,
        });
        Ok(())
    }

    pub fn budget(&self) -> Duration {
        self.active
            .as_ref()
            .map(|(_, end)| end.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(5))
            .min(Duration::from_secs(5))
    }
}
