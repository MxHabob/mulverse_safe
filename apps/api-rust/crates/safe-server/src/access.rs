use axum::http::{HeaderMap, StatusCode, header};
use safe_app::defense::{Policy, Principal};
use safe_infra::adapters::telemetry::TelemetryStore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
};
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
    console_token_hash: Option<[u8; 32]>,
    pub console_token: Option<String>,
    telemetry_tx: tokio::sync::broadcast::Sender<Uuid>,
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
        let (telemetry_tx, _) = tokio::sync::broadcast::channel(128);
        Ok(Self {
            store,
            grants,
            response_devices,
            signer: None,
            hybrid_signer: None,
            console_token_hash: None,
            console_token: None,
            telemetry_tx,
        })
    }

    pub async fn from_data_dir(
        directory: &Path,
        explicit_console_token: Option<String>,
    ) -> Result<Arc<Self>, &'static str> {
        let _ = std::fs::create_dir_all(directory);
        let database = directory.join("monitoring.db");
        let store = TelemetryStore::open(&format!("sqlite://{}?mode=rwc", database.display()))
            .await
            .map_err(|_| "cannot open monitoring database")?;

        let ed_key_path = directory.join("org_policy_ed25519.key");
        let ed_seed: [u8; 32] = if let Ok(raw) = std::fs::read_to_string(&ed_key_path) {
            let mut buf = [0u8; 32];
            if hex::decode_to_slice(raw.trim(), &mut buf).is_ok() {
                buf
            } else {
                let fresh = Self::generate_32_bytes();
                let _ = std::fs::write(&ed_key_path, hex::encode(fresh));
                fresh
            }
        } else {
            let fresh = Self::generate_32_bytes();
            let _ = std::fs::write(&ed_key_path, hex::encode(fresh));
            fresh
        };
        let signer = ed25519_dalek::SigningKey::from_bytes(&ed_seed);

        let mqv_key_path = directory.join("org_policy_mqs1.blob");
        let hybrid_signer = if let Ok(raw) = std::fs::read(&mqv_key_path) {
            safe_crypto::ms_pqv::HybridSigner::from_signing_blob(&raw).ok()
        } else {
            None
        }
        .or_else(|| {
            let generated = safe_crypto::ms_pqv::HybridSigner::generate(
                safe_crypto::ms_pqv::suites::SUITE_MQG1_ED25519_MLDSA65,
            )
            .ok()?;
            let _ = std::fs::write(&mqv_key_path, generated.signing_blob());
            Some(generated)
        });

        let console_key_path = directory.join("org_console.key");
        let token = explicit_console_token
            .filter(|t| t.trim().len() >= 32)
            .unwrap_or_else(|| {
                if let Ok(existing) = std::fs::read_to_string(&console_key_path) {
                    let trimmed = existing.trim().to_string();
                    if trimmed.len() >= 32 {
                        return trimmed;
                    }
                }
                let generated = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                let _ = std::fs::write(&console_key_path, &generated);
                generated
            });
        let console_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let (telemetry_tx, _) = tokio::sync::broadcast::channel(128);

        let service = Arc::new(Self {
            store,
            grants: Vec::new(),
            response_devices: std::collections::HashMap::new(),
            signer: Some(signer),
            hybrid_signer,
            console_token_hash: Some(console_hash),
            console_token: Some(token),
            telemetry_tx,
        });
        Self::spawn_retention_task(&service, 90);
        Ok(service)
    }

    fn spawn_retention_task(service: &Arc<Self>, default_retention_days: u16) {
        let mut overrides = std::collections::HashMap::new();
        for (_, grant) in &service.grants {
            overrides.insert(grant.organization, grant.policy.retention_days);
        }
        let weak = Arc::downgrade(service);
        tokio::spawn(async move {
            while let Some(service) = weak.upgrade() {
                if service
                    .store
                    .purge_all_orgs(default_retention_days, &overrides)
                    .await
                    .is_err()
                {
                    tracing::error!("Monitoring retention cleanup failed");
                }
                drop(service);
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
    }

    pub fn notify_telemetry_change(&self, organization_id: Uuid) {
        let _ = self.telemetry_tx.send(organization_id);
    }

    pub fn subscribe_telemetry(&self) -> tokio::sync::broadcast::Receiver<Uuid> {
        self.telemetry_tx.subscribe()
    }

    fn generate_32_bytes() -> [u8; 32] {
        let a = *Uuid::new_v4().as_bytes();
        let b = *Uuid::new_v4().as_bytes();
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&a);
        out[16..].copy_from_slice(&b);
        out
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
        let mode = std::env::var("SAFE_SERVER_MODE")
            .unwrap_or_default()
            .to_lowercase();
        if mode == "saas" {
            tracing::info!("SAFE_SERVER_MODE=saas: monitoring/SOC data plane disabled on SaaS");
            return None;
        }

        let directory = std::env::var_os("SAFE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("mulverse-safe"));
        let _ = std::fs::create_dir_all(&directory);

        let Some(path) = std::env::var_os("SAFE_TENANTS_FILE") else {
            if mode == "org" || mode == "all" {
                let console_token = std::env::var("SAFE_ORG_CONSOLE_TOKEN").ok();
                return Self::from_data_dir(&directory, console_token).await.ok();
            }
            return None;
        };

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
        Self::spawn_retention_task(&service, 90);
        Some(service)
    }

    pub async fn authorize_async(
        &self,
        headers: &HeaderMap,
        read: bool,
    ) -> Result<Access, StatusCode> {
        let key = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .filter(|k| (32..=512).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let digest = Sha256::digest(key.as_bytes());

        if let Some(ref console_hash) = self.console_token_hash {
            if bool::from(console_hash[..].ct_eq(&digest[..])) {
                let org_id = headers
                    .get("x-safe-org-id")
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| Uuid::parse_str(s.trim()).ok())
                    .filter(|id| !id.is_nil())
                    .unwrap_or_else(|| Uuid::from_u128(1));
                return Ok(Access {
                    organization: org_id,
                    principal: Principal::Analyst(org_id),
                    policy: Policy {
                        version: 1,
                        auto_isolate: false,
                        retention_days: 90,
                    },
                });
            }
        }

        let mut found = None;
        for (hash, access) in &self.grants {
            if bool::from(hash[..].ct_eq(&digest[..])) {
                found = Some(*access);
            }
        }
        if let Some(access) = found {
            if matches!(
                access.principal,
                Principal::Reader | Principal::Analyst(_) | Principal::Responder(_)
            ) != read
            {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(access);
        }

        let hex_hash = hex::encode(digest);
        if let Ok(Some((org, device_id, enforce))) = self.store.lookup_endpoint(&hex_hash).await {
            if read {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(Access {
                organization: org,
                principal: Principal::Endpoint(device_id),
                policy: Policy {
                    version: 1,
                    auto_isolate: enforce,
                    retention_days: 90,
                },
            });
        }

        Err(StatusCode::UNAUTHORIZED)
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
