mod detection;
#[allow(dead_code)]
mod ingest;
mod policy;
#[cfg(test)]
mod tests;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use chrono::Utc;
use ed25519_dalek::VerifyingKey;
use policy::{Agent, Firewall, Trust};
use safe_domain::entities::response::*;
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    organization_id: Uuid,
    device_id: Uuid,
    endpoint_key: String,
    policy_public_key: String,
    #[serde(default)]
    policy_public_key_mqv1: Option<String>,
    #[serde(default)]
    version_anchor_path: Option<String>,
    minimum_policy_version: u32,
    api_url: String,
    management_ip: IpAddr,
    #[serde(default)]
    enforce: bool,
    #[serde(default)]
    allow_isolation: bool,
    #[serde(default)]
    detection: Option<detection::Rules>,
    #[serde(default)]
    eve_log_path: Option<String>,
}
struct Simulation;
impl Firewall for Simulation {
    fn install(&mut self, _: &Command) -> Result<(), ()> {
        Err(())
    }
    fn healthy(&self) -> bool {
        false
    }
    fn clear(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

impl Config {
    fn load(path: &Path) -> Result<Self, ()> {
        Self::read(std::fs::File::open(path).map_err(|_| ())?)
    }
    fn read(reader: impl std::io::Read) -> Result<Self, ()> {
        use std::io::Read;
        let mut bytes = Vec::new();
        reader
            .take(4_194_305)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() > 4_194_304 {
            return Err(());
        }
        let cfg: Self = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if cfg.detection.is_some() {
            detection::Engine::new(&cfg)?;
        }
        Ok(cfg)
    }
    fn endpoint(&self) -> Result<Url, ()> {
        let url = Url::parse(&self.api_url).map_err(|_| ())?;
        let private_lan = matches!(self.management_ip, IpAddr::V4(v4) if v4.is_private());
        let local = ((self.management_ip.is_loopback() && !self.enforce) || private_lan)
            && url.scheme() == "http";
        if !(url.scheme() == "https" || local)
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || self.organization_id.is_nil()
            || self.device_id.is_nil()
            || self.minimum_policy_version == 0
            || !(32..=256).contains(&self.endpoint_key.len())
            || !self.endpoint_key.bytes().all(|b| b.is_ascii_graphic())
            || (self.enforce && !eligible_destination(self.management_ip))
        {
            return Err(());
        }
        match url.host().ok_or(())? {
            url::Host::Ipv4(v) if IpAddr::V4(v) != self.management_ip => return Err(()),
            url::Host::Ipv6(v) if IpAddr::V6(v) != self.management_ip => return Err(()),
            _ => {}
        }
        url.join("/api/v1/endpoint/sync").map_err(|_| ())
    }
    fn trust(&self) -> Result<Trust, ()> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(&self.policy_public_key, &mut bytes).map_err(|_| ())?;
        let public_key = VerifyingKey::from_bytes(&bytes).map_err(|_| ())?;
        if public_key.is_weak() {
            return Err(());
        }
        let hybrid_public_key_mqv1 = match &self.policy_public_key_mqv1 {
            Some(hex_vk) => {
                let raw = hex::decode(hex_vk.trim()).map_err(|_| ())?;
                safe_crypto::ms_pqv::parse_verification_blob(&raw).map_err(|_| ())?;
                Some(raw)
            }
            None => None,
        };
        let version_anchor = self.version_anchor_path.as_ref().map(|p| {
            safe_crypto::signing_domains::PersistentVersionAnchor::new(std::path::PathBuf::from(p))
        });
        let minimum_version = match &version_anchor {
            Some(anchor) => anchor
                .load_or(self.minimum_policy_version)
                .map_err(|_| ())?,
            None => self.minimum_policy_version,
        };
        Ok(Trust {
            organization: self.organization_id,
            device: self.device_id,
            public_key,
            hybrid_public_key_mqv1,
            version_anchor,
            management: self.management_ip,
            allow_isolation: self.allow_isolation,
            minimum_version,
        })
    }
}

async fn sync(
    client: &reqwest::Client,
    url: &Url,
    key: &str,
    body: &SyncRequest,
) -> Result<SignedPolicy, ()> {
    let response = client
        .post(url.clone())
        .bearer_auth(key)
        .json(body)
        .send()
        .await
        .map_err(|_| ())?;
    bounded_json(response).await
}

async fn bounded_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, ()> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if bytes.len() + chunk.len() > 16384 {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| ())
}

pub(crate) fn next_adaptive_backoff(
    had_activity: bool,
    current: Duration,
    min: Duration,
    max: Duration,
) -> Duration {
    if had_activity {
        min
    } else {
        current.saturating_mul(2).min(max).max(min)
    }
}

async fn run<F: Firewall>(cfg: Config, firewall: F, once: bool) -> Result<(), ()> {
    let url = cfg.endpoint()?;
    let address = SocketAddr::new(cfg.management_ip, url.port_or_known_default().ok_or(())?);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(url.host_str().ok_or(())?, address)
        .timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| ())?;
    let mut agent = Agent {
        trust: cfg.trust()?,
        firewall,
        enforce: cfg.enforce,
        active: None,
        ack: None,
    };
    let monitor = if !once && cfg.detection.is_some() {
        Some(detection::start(
            &cfg,
            client.clone(),
            url.join("/api/v1/desktop/events").map_err(|_| ())?,
        )?)
    } else {
        None
    };
    if !once && let Some(ref eve_path) = cfg.eve_log_path {
        let tail_client = client.clone();
        let events_url = url.join("/api/v1/desktop/events").map_err(|_| ())?;
        let key = cfg.endpoint_key.clone();
        let mut tailer = ingest::live_tail::LiveLogTailer::new(eve_path, true);
        tokio::spawn(async move {
            let mut poll_delay = Duration::from_millis(500);
            let min_delay = Duration::from_millis(500);
            let max_delay = Duration::from_secs(2);
            while !STOP.load(Ordering::Acquire) {
                let alerts = tailer.poll_alerts(64);
                let had_alerts = !alerts.is_empty();
                for alert in alerts {
                    let event = safe_domain::entities::telemetry::TelemetryEvent {
                        event_id: alert.id,
                        payload: safe_domain::entities::telemetry::Observation::Alert(alert),
                    };
                    let _ = tail_client
                        .post(events_url.clone())
                        .bearer_auth(&key)
                        .json(&event)
                        .send()
                        .await;
                }
                poll_delay = next_adaptive_backoff(had_alerts, poll_delay, min_delay, max_delay);
                let mut remaining = poll_delay;
                while !remaining.is_zero() && !STOP.load(Ordering::Acquire) {
                    let step = remaining.min(Duration::from_millis(250));
                    tokio::time::sleep(step).await;
                    remaining = remaining.saturating_sub(step);
                }
            }
        });
    }
    let mut reporting = false;
    while !STOP.load(Ordering::Acquire) {
        agent.expire(Utc::now(), Instant::now())?;
        let request = SyncRequest {
            mode: Some(if cfg.enforce {
                AgentMode::Enforce
            } else {
                AgentMode::Simulate
            }),
            detection: monitor.as_ref().map(|m| m.health()),
            nonce: Uuid::new_v4(),
            acknowledgement: agent.ack.clone(),
        };
        let reply = tokio::time::timeout(
            agent.budget(),
            sync(&client, &url, &cfg.endpoint_key, &request),
        )
        .await;
        let result = match reply {
            Ok(Ok(signed)) => agent.apply(signed, request.nonce, Utc::now(), Instant::now()),
            _ => Err(()),
        };
        agent.expire(Utc::now(), Instant::now())?;
        if once {
            result?;
            if reporting || agent.ack.is_none() {
                println!("Simulation completed. No system rules changed.");
                break;
            }
            reporting = true;
            continue;
        }
        for _ in 0..10 {
            if STOP.load(Ordering::Acquire) || agent.budget().is_zero() {
                break;
            }
            tokio::time::sleep(agent.budget().min(Duration::from_millis(500))).await;
        }
    }
    agent.firewall.clear()
}

fn simulate(path: &Path) -> Result<(), ()> {
    let mut cfg = Config::load(path)?;
    cfg.enforce = false;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?
        .block_on(run(cfg, Simulation, true))
}

pub(crate) fn resolve_windows_config_path(
    explicit: Option<&Path>,
    exe_path: Option<&Path>,
    program_data: Option<&str>,
) -> Option<std::path::PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Some(exe) = exe_path {
        let adjacent = exe.with_file_name("agent.json");
        if adjacent.is_file() {
            return Some(adjacent);
        }
    }
    if let Some(pd) = program_data.filter(|s| !s.trim().is_empty()) {
        let pd_cfg = std::path::PathBuf::from(pd)
            .join("MulverseSafe")
            .join("agent.json");
        if pd_cfg.is_file() {
            return Some(pd_cfg);
        }
    }
    exe_path.map(|exe| exe.with_file_name("agent.json"))
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let result = match args.as_slice() {
        [_, mode, path] if mode == "--check-config" => {
            Config::load(Path::new(path)).and_then(|config| {
                config.endpoint()?;
                config.trust()?;
                Ok(())
            })
        }
        [_, mode, path, records @ ..] if mode == "--inspect-log" && !records.is_empty() => {
            detection::inspect(Path::new(path), records)
        }
        [_, mode, path] if mode == "--simulate-once" => simulate(Path::new(path)),
        #[cfg(unix)]
        [_, mode, path] if mode == "--service" => unix::service(Path::new(path)),
        #[cfg(unix)]
        [_, mode, path] if mode == "--inspect-once" => detection::inspect_once(Path::new(path)),
        #[cfg(windows)]
        [_, mode] if mode == "--service" => windows::dispatch(None),
        #[cfg(windows)]
        [_, mode, path] if mode == "--service" => {
            windows::dispatch(Some(std::path::PathBuf::from(path)))
        }
        _ => {
            eprintln!(
                "Usage: safe-agent --check-config CONFIG | --inspect-log CONFIG EVENT.xml ... | --simulate-once CONFIG | --service [CONFIG] (Windows SCM) | --service CONFIG | --inspect-once CONFIG (Linux/macOS)"
            );
            Err(())
        }
    };
    if result.is_err() {
        eprintln!("Agent unavailable. Check configuration, service privileges and server trust.");
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    }
}
