//! Read-only snapshots. No command lines, file paths or content are uploaded.
use super::*;
use safe_domain::entities::response::Collector;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

const MAX_PROCESSES: usize = 16384;
const MAX_SOCKETS: usize = 65536;
const MAX_HASH: u64 = 128 * 1024 * 1024;
const BUDGET: u64 = 256 * 1024 * 1024;
type Peers = HashMap<u32, BTreeSet<IpAddr>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Process {
    pid: u32,
    born: u64,
    path: PathBuf,
    image: Stamp,
}

// Walk from / with directory handles, never following a link or blocking on a FIFO.
fn protected(path: &Path) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let mut dir = File::open("/")?;
    let mut parts = path.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let name = std::ffi::CString::new(name.as_bytes())?;
        let flags =
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        let flags = if parts.peek().is_some() {
            flags | libc::O_DIRECTORY
        } else {
            flags
        };
        // SAFETY: the parent descriptor and single nul-terminated component remain live.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat transferred ownership of a fresh descriptor.
        dir = unsafe { File::from_raw_fd(fd) };
    }
    if !dir.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(dir)
}

fn hash(mut file: File, stamp: Stamp, budget: &mut u64) -> io::Result<[u8; 32]> {
    let meta = file.metadata()?;
    if !meta.is_file() || Stamp::of(&meta) != stamp || stamp.size > MAX_HASH || stamp.size > *budget
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    *budget -= stamp.size;
    let mut out = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut read = 0;
    loop {
        if crate::STOP.load(std::sync::atomic::Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > stamp.size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        out.update(&buf[..n]);
    }
    if read != stamp.size || Stamp::of(&file.metadata()?) != stamp {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(out.finalize().into())
}

#[derive(Default)]
struct Scanner {
    files: HashMap<String, Option<Stamp>>,
    hashes: HashMap<Stamp, [u8; 32]>,
    active: HashSet<(Uuid, Option<IpAddr>)>,
    primary: HashMap<Uuid, IpAddr>,
}

fn finding(
    device_id: Uuid,
    correlation_id: Uuid,
    kind: EvidenceKind,
    peer: Option<IpAddr>,
) -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::new_v4(),
        payload: Observation::Finding(Finding {
            device_id,
            correlation_id,
            kind,
            observed_at: Utc::now(),
            sysmon_record_id: None,
            destination_ip: peer.map(|ip| ip.to_string()),
        }),
    }
}

fn problem(health: &mut DetectionHealth) {
    health.partial = Some(true);
    health.errors = health.errors.saturating_add(1);
}

impl Scanner {
    fn files(&mut self, engine: &mut Engine, emit: &mut impl FnMut(TelemetryEvent)) {
        let mut budget = BUDGET;
        for name in &engine.files {
            let file = match protected(Path::new(name)) {
                Ok(f) => Some(f),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(_) => {
                    problem(&mut engine.health);
                    if self.files.remove(name).is_some_and(|v| v.is_some()) {
                        emit(finding(
                            engine.device,
                            Uuid::new_v4(),
                            EvidenceKind::ProtectedFileChange,
                            None,
                        ));
                    }
                    continue;
                }
            };
            let stamp = match file.as_ref().map(|f| f.metadata()).transpose() {
                Ok(v) => v.as_ref().map(Stamp::of),
                Err(_) => {
                    problem(&mut engine.health);
                    continue;
                }
            };
            let previous = self.files.get(name).copied();
            if previous == Some(stamp) {
                continue;
            }
            let mut matched = false;
            if let (Some(f), Some(stamp)) = (file, stamp)
                && !engine.hashes.is_empty()
            {
                match hash(f, stamp, &mut budget) {
                    Ok(value) => matched = engine.hashes.contains(&value),
                    Err(_) => {
                        problem(&mut engine.health);
                        if stamp.size <= MAX_HASH {
                            continue;
                        }
                    }
                }
            }
            self.files.insert(name.clone(), stamp);
            if matched || previous.is_some() {
                engine.health.last_file_at = Some(Utc::now());
                let kind = if matched {
                    EvidenceKind::FileHashMatch
                } else {
                    EvidenceKind::ProtectedFileChange
                };
                emit(finding(engine.device, Uuid::new_v4(), kind, None));
            }
        }
    }

    fn scan(&mut self, engine: &mut Engine, emit: &mut impl FnMut(TelemetryEvent)) {
        engine.health.collector = Some(platform::SOURCE);
        engine.health.partial = Some(false);
        self.files(engine, emit);
        let mut processes = Vec::new();
        match platform::pids() {
            Ok(ids) => {
                if ids.len() >= MAX_PROCESSES {
                    problem(&mut engine.health);
                }
                for pid in ids.into_iter().take(MAX_PROCESSES) {
                    match platform::process(pid) {
                        Ok(p) => processes.push(p),
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                            engine.health.partial = Some(true)
                        }
                        Err(_) => (), // A process can exit during enumeration.
                    }
                }
            }
            Err(_) => problem(&mut engine.health),
        }
        let peers = match platform::connections(&processes, &engine.addresses, &mut engine.health) {
            Ok(peers) => peers,
            Err(_) => {
                problem(&mut engine.health);
                HashMap::new()
            }
        };
        engine.health.subscribed = !processes.is_empty();
        if !processes.is_empty() {
            engine.health.last_process_at = Some(Utc::now());
        } else {
            problem(&mut engine.health);
        }
        self.evaluate(engine, processes, peers, emit);
        engine.health.last_scan_at = Some(Utc::now());
    }

    fn evaluate(
        &mut self,
        engine: &mut Engine,
        processes: Vec<Process>,
        peers: Peers,
        emit: &mut impl FnMut(TelemetryEvent),
    ) {
        let mut budget = BUDGET;
        let mut active = HashSet::new();
        let mut live = HashSet::new();
        let mut live_ids = HashSet::new();
        for p in processes {
            if crate::STOP.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            live.insert(p.image);
            let malicious = if engine.hashes.is_empty() {
                false
            } else {
                if !self.hashes.contains_key(&p.image) {
                    match platform::open_image(&p).and_then(|f| hash(f, p.image, &mut budget)) {
                        Ok(value) => {
                            self.hashes.insert(p.image, value);
                        }
                        Err(_) => {
                            engine.health.partial = Some(true);
                            engine.health.missing_hashes =
                                engine.health.missing_hashes.saturating_add(1);
                        }
                    }
                }
                self.hashes
                    .get(&p.image)
                    .is_some_and(|h| engine.hashes.contains(h))
            };
            let ips = peers.get(&p.pid);
            if !malicious && ips.is_none() && self.primary.is_empty() {
                continue;
            }
            // Never attribute sockets or a hash after PID reuse, exec or an image change.
            if platform::process(p.pid).as_ref().ok() != Some(&p) {
                continue;
            }
            let id = engine.id(&format!("native/{}/{}/{:?}", p.pid, p.born, p.image));
            live_ids.insert(id);
            if malicious {
                active.insert((id, None));
                if !self.active.contains(&(id, None)) {
                    emit(finding(
                        engine.device,
                        id,
                        EvidenceKind::MaliciousExecution,
                        None,
                    ));
                }
            }
            for &ip in ips.into_iter().flatten() {
                if !engine.addresses.contains(&ip) {
                    continue;
                }
                active.insert((id, Some(ip)));
                if self.active.contains(&(id, Some(ip))) {
                    continue;
                }
                let primary = *self.primary.entry(id).or_insert(ip);
                let correlation = if primary == ip {
                    id
                } else {
                    engine.id(&format!("peer/{id}/{ip}"))
                };
                let (kind, peer) = if engine.confirm_peers {
                    (EvidenceKind::ConfirmedMaliciousConnection, Some(ip))
                } else {
                    (EvidenceKind::SuspiciousConnection, None)
                };
                emit(finding(engine.device, correlation, kind, peer));
            }
        }
        self.primary.retain(|id, _| live_ids.contains(id));
        self.active = active;
        self.hashes.retain(|stamp, _| live.contains(stamp));
    }
}

pub fn collect(
    engine: &mut Engine,
    status: &tokio::sync::watch::Sender<DetectionHealth>,
    stopped: &impl Fn() -> bool,
    emit: &mut impl FnMut(TelemetryEvent),
) {
    let mut scanner = Scanner::default();
    let min_delay = Duration::from_secs(2);
    let max_delay = Duration::from_secs(5);
    let mut delay = min_delay;
    while !stopped() {
        let mut emitted = false;
        scanner.scan(engine, &mut |event| {
            emitted = true;
            emit(event);
        });
        status.send_replace(engine.health.clone());
        delay = crate::next_adaptive_backoff(emitted, delay, min_delay, max_delay);
        let mut remaining = delay;
        while !remaining.is_zero() {
            if stopped() {
                return;
            }
            let step = remaining.min(Duration::from_millis(100));
            std::thread::sleep(step);
            remaining = remaining.saturating_sub(step);
        }
    }
}

pub fn inspect_once(path: &Path) -> Result<(), ()> {
    let cfg = Config::load(path)?;
    let mut engine = Engine::new(&cfg)?;
    if engine.files.iter().any(|v| !v.starts_with('/')) {
        return Err(());
    }
    Scanner::default().scan(&mut engine, &mut |event| {
        println!("{}", serde_json::to_string(&event).unwrap())
    });
    eprintln!("{}", serde_json::to_string(&engine.health).map_err(|_| ())?);
    if engine.health.subscribed {
        Ok(())
    } else {
        Err(())
    }
}
