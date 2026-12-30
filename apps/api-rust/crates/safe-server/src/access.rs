use axum::http::{HeaderMap, StatusCode, header};
use safe_app::defense::{Policy, Principal};
use safe_infra::adapters::telemetry::TelemetryStore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Organization {
    organization_id: Uuid,
    retention_days: u16,
    policy_version: u32,
    #[serde(default)]
    auto_isolate: bool,
    credentials: Vec<Credential>,
    #[serde(default)]
    response_devices: Vec<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    sha256: String,
    role: Role,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Reader,
    Analyst(Uuid),
    Responder(Uuid),
    Gateway,
    Endpoint(Uuid),
}

#[derive(Clone, Copy)]
pub struct Access {
    pub organization: Uuid,
    pub principal: Principal,
    pub policy: Policy,
}
pub struct Monitoring {
    pub store: TelemetryStore,
    grants: Vec<([u8; 32], Access)>,
    response_devices: std::collections::HashMap<Uuid, Vec<Uuid>>,
    pub(crate) signer: Option<ed25519_dalek::SigningKey>,
    pub(crate) hybrid_signer: Option<safe_crypto::ms_pqv::HybridSigner>,
}

pub type Monitor = Option<Arc<Monitoring>>;

impl Monitoring {
    pub async fn load(json: &[u8], url: &str) -> Result<Self, &'static str> {
        let tenants: Vec<Organization> =
            serde_json::from_slice(json).map_err(|_| "invalid tenant configuration")?;
        let mut orgs = HashSet::new();
        let mut keys = HashSet::new();
        let mut grants = Vec::new();
        let mut response_devices = std::collections::HashMap::new();
        for tenant in tenants {
            let organization = tenant.organization_id;
            if organization.is_nil()
                || !orgs.insert(organization)
                || tenant.retention_days == 0
                || tenant.policy_version == 0
                || tenant.credentials.is_empty()
            {
                return Err("invalid organization or policy");
            }
            let policy = Policy {
                version: tenant.policy_version,
                auto_isolate: tenant.auto_isolate,
                retention_days: tenant.retention_days,
            };
            if tenant.response_devices.iter().any(|id| {
                !tenant
                    .credentials
                    .iter()
                    .any(|c| matches!(c.role,Role::Endpoint(device) if device==*id))
            }) {
                return Err("response device is not enrolled");
            }
            response_devices.insert(organization, tenant.response_devices);
            for credential in tenant.credentials {
                let mut hash = [0u8; 32];
                hex::decode_to_slice(&credential.sha256, &mut hash)
                    .map_err(|_| "invalid credential digest")?;
                if !keys.insert(hash) {
                    return Err("duplicate credential");
                }
                let principal = match credential.role {
                    Role::Reader => Principal::Reader,
                    Role::Responder(id) if !id.is_nil() => Principal::Responder(id),
                    Role::Analyst(id) if !id.is_nil() => Principal::Analyst(id),
                    Role::Gateway => Principal::Gateway,
                    Role::Endpoint(id) if !id.is_nil() => Principal::Endpoint(id),
                    _ => return Err("invalid device identity"),
                };
                grants.push((
                    hash,
                    Access {
                        organization,
                        principal,
                        policy,
                    },
                ));
            }
        }
        if grants.is_empty() {
            return Err("missing credentials");
        }
        let store = TelemetryStore::open(url)
            .await
            .map_err(|_| "cannot open monitoring database")?;
        Ok(Self {
            store,
            grants,
            response_devices,
            signer: None,
            hybrid_signer: None,
        })
    }

    pub fn with_signer(mut self, key: [u8; 32]) -> Self {
        self.signer = Some(ed25519_dalek::SigningKey::from_bytes(&key));
        self
    }

    pub fn with_hybrid_signer(mut self, signer: safe_crypto::ms_pqv::HybridSigner) -> Self {
        self.hybrid_signer = Some(signer);
        self
    }

    pub fn enabled_devices(&self, org: Uuid) -> &[Uuid] {
        if self.signer.is_none() && self.hybrid_signer.is_none() {
            return &[];
        }
        self.response_devices
            .get(&org)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub async fn from_env() -> Monitor {
        let path = std::env::var_os("SAFE_TENANTS_FILE")?;
        // The license runtime has a temporary fallback. Never use it for organization data.
        let directory = PathBuf::from(
            std::env::var_os("SAFE_DATA_DIR").expect("SAFE_DATA_DIR required for monitoring"),
        );
        let json = std::fs::read(path).expect("cannot read tenant configuration");
        let database = directory.join("monitoring.db");
        let mut service = Self::load(&json, &format!("sqlite://{}?mode=rwc", database.display()))
            .await
            .expect("monitoring initialization failed");
        if let Some(path) = std::env::var_os("SAFE_POLICY_MQS1_FILE") {
            let raw = std::fs::read(path).expect("cannot read MQG1 hybrid policy signing key");
            let signer = safe_crypto::ms_pqv::HybridSigner::from_signing_blob(&raw)
                .expect("invalid MQS1 hybrid policy signing key");
            service = service.with_hybrid_signer(signer);
        } else if let Some(path) = std::env::var_os("SAFE_POLICY_KEY_FILE") {
            let secret = std::fs::read_to_string(path).expect("cannot read policy signing key");
            let mut seed = [0u8; 32];
            hex::decode_to_slice(secret.trim(), &mut seed).expect("invalid policy signing key");
            service = service.with_signer(seed);
        }
        let service = Arc::new(service);
        let weak = Arc::downgrade(&service);
        tokio::spawn(async move {
            while let Some(service) = weak.upgrade() {
                let mut seen = HashSet::new();
                for (_, grant) in &service.grants {
                    if seen.insert(grant.organization)
                        && service
                            .store
                            .purge(grant.organization, grant.policy.retention_days)
                            .await
                            .is_err()
                    {
                        tracing::error!("Monitoring retention cleanup failed");
                    }
                }
                drop(service);
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
        Some(service)
    }

    pub fn authorize(&self, headers: &HeaderMap, read: bool) -> Result<Access, StatusCode> {
        let key = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .filter(|k| (32..=256).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let digest = Sha256::digest(key.as_bytes());
        let mut found = None;
        for (hash, access) in &self.grants {
            if bool::from(hash[..].ct_eq(&digest[..])) {
                found = Some(*access);
            }
        }
        let access = found.ok_or(StatusCode::UNAUTHORIZED)?;
        if matches!(
            access.principal,
            Principal::Reader | Principal::Analyst(_) | Principal::Responder(_)
        ) != read
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(access)
    }
}
