//! Local matching. Only typed findings leave this module, never event XML or paths.
use crate::Config;
use chrono::{DateTime, Utc};
use safe_domain::entities::{
    response::{DetectionHealth, eligible_destination},
    telemetry::{EvidenceKind, Finding, Observation, TelemetryEvent},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};
use uuid::Uuid;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native;
#[cfg(windows)]
mod sysmon;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use native::inspect_once;
mod transport;
pub use transport::start;
#[cfg(test)]
mod tests;

pub const MAX_XML: usize = 256 * 1024;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    malicious_sha256: Vec<String>,
    malicious_ips: Vec<IpAddr>,
    protected_files: Vec<String>,
    confirm_established_peers: bool,
}

fn path_key(value: &str) -> Result<String, ()> {
    if value.starts_with('/') {
        if value.len() > 4096
            || value.chars().any(char::is_control)
            || value[1..]
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(());
        }
        return Ok(value.to_owned());
    }
    let bytes = value.as_bytes();
    if !(4..=2048).contains(&bytes.len())
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || value[3..].contains([':', '/', '*', '?'])
        || value[3..]
            .split('\\')
            .any(|part| matches!(part, "" | "." | ".."))
        || value.chars().any(char::is_control)
    {
        return Err(());
    }
    Ok(value.to_lowercase())
}

fn digest(value: &str) -> Result<[u8; 32], ()> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

pub struct Engine {
    device: Uuid,
    hashes: HashSet<[u8; 32]>,
    addresses: HashSet<IpAddr>,
    files: HashSet<String>,
    // Only the first confirmed destination can share a process incident.
    destinations: HashMap<Uuid, (IpAddr, DateTime<Utc>)>,
    #[cfg(unix)]
    confirm_peers: bool,
    pub health: DetectionHealth,
}

#[cfg(unix)]
impl Rules {
    pub fn valid_native(&self) -> bool {
        self.protected_files.iter().all(|s| s.starts_with('/'))
    }
}

impl Engine {
    pub fn new(config: &Config) -> Result<Self, ()> {
        let rules = config.detection.as_ref().ok_or(())?;
        #[cfg(windows)]
        if rules.confirm_established_peers
            || rules.protected_files.iter().any(|s| s.starts_with('/'))
        {
            return Err(());
        }
        if rules.malicious_sha256.len() > 16384
            || rules.malicious_ips.len() > 16384
            || rules.protected_files.len() > 1024
            || rules
                .malicious_ips
                .iter()
                .any(|ip| !eligible_destination(*ip) || *ip == config.management_ip)
            || (rules.malicious_ips.is_empty()
                && rules.malicious_sha256.is_empty()
                && rules.protected_files.is_empty())
        {
            return Err(());
        }
        Ok(Self {
            device: config.device_id,
            hashes: rules
                .malicious_sha256
                .iter()
                .map(|s| digest(s))
                .collect::<Result<_, _>>()?,
            addresses: rules.malicious_ips.iter().copied().collect(),
            files: rules
                .protected_files
                .iter()
                .map(|s| path_key(s))
                .collect::<Result<_, _>>()?,
            destinations: HashMap::new(),
            #[cfg(unix)]
            confirm_peers: rules.confirm_established_peers,
            health: DetectionHealth::default(),
        })
    }

    // Stable across reconnects and replays. The original event timestamp is preserved.
    fn id(&self, key: &str) -> Uuid {
        let hash = Sha256::new()
            .chain_update(b"Mulverse Safe/sysmon/v1\0")
            .chain_update(self.device.as_bytes())
            .chain_update(key.as_bytes())
            .finalize();
        Uuid::from_bytes(hash[..16].try_into().unwrap())
    }

    pub fn observe(&mut self, xml: &str, now: DateTime<Utc>) -> Result<Option<TelemetryEvent>, ()> {
        if xml.len() > MAX_XML {
            return Err(());
        }
        let doc = roxmltree::Document::parse_with_options(
            xml,
            roxmltree::ParsingOptions {
                nodes_limit: 512,
                allow_dtd: false,
            },
        )
        .map_err(|_| ())?;
        let root = doc.root_element();
        if !root.has_tag_name("Event") {
            return Err(());
        }
        let child = |name: &str| root.children().find(|n| n.has_tag_name(name)).ok_or(());
        let system = child("System")?;
        let field = |name: &str| system.children().find(|n| n.has_tag_name(name)).ok_or(());
        if field("Provider")?.attribute("Name") != Some("Microsoft-Windows-Sysmon")
            || field("Channel")?.text() != Some("Microsoft-Windows-Sysmon/Operational")
        {
            return Err(());
        }
        let number = |name: &str| {
            field(name)?
                .text()
                .ok_or(())?
                .parse::<u64>()
                .map_err(|_| ())
        };
        let record = number("EventRecordID")?;
        let code = number("EventID")?;
        let at = field("TimeCreated")?
            .attribute("SystemTime")
            .ok_or(())?
            .parse::<DateTime<Utc>>()
            .map_err(|_| ())?;
        if !(1..=9_007_199_254_740_991).contains(&record)
            || at > now + chrono::Duration::seconds(30)
        {
            return Err(());
        }
        if at < now - chrono::Duration::minutes(10) {
            self.health.errors = self.health.errors.saturating_add(1);
            return Ok(None);
        }
        let data = child("EventData")?;
        let get = |name: &str| {
            data.children()
                .find(|n| n.has_tag_name("Data") && n.attribute("Name") == Some(name))
                .and_then(|n| n.text())
        };
        let process = || {
            get("ProcessGuid")
                .and_then(|s| s.parse::<Uuid>().ok())
                .filter(|id| !id.is_nil())
                .ok_or(())
        };
        let sha = || -> Result<Option<[u8; 32]>, ()> {
            let mut sha = None;
            for entry in get("Hashes")
                .or_else(|| get("Hash"))
                .unwrap_or("")
                .split(',')
            {
                if let Some((algo, val)) = entry.trim().split_once('=')
                    && algo.eq_ignore_ascii_case("sha256")
                {
                    if sha.is_some() {
                        return Err(());
                    }
                    sha = Some(digest(val)?);
                }
            }
            Ok(sha)
        };
        let event_id = self.id(&format!("record/{record}/{code}/{at}"));
        let mut destination_ip = None;
        let (kind, correlation_id) = match code {
            1 => {
                self.health.last_process_at = Some(at);
                let Some(hash) = sha()? else {
                    self.health.missing_hashes = self.health.missing_hashes.saturating_add(1);
                    return Ok(None);
                };
                if !self.hashes.contains(&hash) {
                    return Ok(None);
                }
                (
                    EvidenceKind::MaliciousExecution,
                    self.id(&format!("process/{}", process()?)),
                )
            }
            3 => {
                self.health.last_connection_at = Some(at);
                match get("Initiated") {
                    Some("true" | "1") => (),
                    Some("false" | "0") => return Ok(None),
                    _ => return Err(()),
                }
                let ip = get("DestinationIp")
                    .ok_or(())?
                    .parse::<IpAddr>()
                    .map_err(|_| ())?
                    .to_canonical();
                if !self.addresses.contains(&ip) {
                    return Ok(None);
                }
                let guid = process()?;
                if self.destinations.len() >= 4096 {
                    self.destinations
                        .retain(|_, (_, seen)| *seen >= now - chrono::Duration::minutes(10));
                }
                let incident = match self.destinations.get(&guid) {
                    Some((first, seen))
                        if *first == ip
                            && at.signed_duration_since(*seen) < chrono::Duration::minutes(10) =>
                    {
                        return Ok(None);
                    }
                    Some((first, _)) if *first == ip => {
                        self.destinations.insert(guid, (ip, at));
                        self.id(&format!("later/{event_id}"))
                    }
                    Some(_) => self.id(&format!("connection/{guid}/{ip}")),
                    None if self.destinations.len() >= 4096 => return Err(()),
                    None => {
                        self.destinations.insert(guid, (ip, at));
                        self.id(&format!("process/{guid}"))
                    }
                };
                destination_ip = Some(ip.to_string());
                (EvidenceKind::ConfirmedMaliciousConnection, incident)
            }
            11 | 15 | 23 | 26 | 29 => {
                self.health.last_file_at = Some(at);
                let kind = if sha()?.is_some_and(|h| self.hashes.contains(&h)) {
                    EvidenceKind::FileHashMatch
                } else if get("TargetFilename")
                    .and_then(|s| path_key(s).ok())
                    .is_some_and(|s| self.files.contains(&s))
                {
                    EvidenceKind::ProtectedFileChange
                } else {
                    return Ok(None);
                };
                (kind, self.id(&format!("file/{event_id}")))
            }
            _ => return Err(()),
        };
        Ok(Some(TelemetryEvent {
            event_id,
            payload: Observation::Finding(Finding {
                device_id: self.device,
                sysmon_record_id: Some(record),
                correlation_id,
                observed_at: at,
                kind,
                destination_ip,
            }),
        }))
    }
}

pub fn inspect(config: &std::path::Path, paths: &[std::ffi::OsString]) -> Result<(), ()> {
    use std::io::Read;
    let mut engine = Engine::new(&Config::load(config)?)?;
    for path in paths {
        let mut xml = String::new();
        std::fs::File::open(path)
            .map_err(|_| ())?
            .take(MAX_XML as u64 + 1)
            .read_to_string(&mut xml)
            .map_err(|_| ())?;
        if let Some(event) = engine.observe(&xml, Utc::now())? {
            println!("{}", serde_json::to_string(&event).map_err(|_| ())?);
        }
    }
    Ok(())
}
