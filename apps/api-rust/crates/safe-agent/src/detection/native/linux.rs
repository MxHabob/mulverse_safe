use super::*;
use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, Ipv6Addr},
    sync::OnceLock,
};

pub(super) const SOURCE: Collector = Collector::Linux;

pub(super) fn pids() -> io::Result<Vec<u32>> {
    Ok(fs::read_dir("/proc")?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .take(MAX_PROCESSES)
        .collect())
}

fn started(pid: u32) -> io::Result<u64> {
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    // comm is parenthesized and may contain spaces, parentheses or non-UTF8 bytes.
    let tail = stat
        .iter()
        .rposition(|b| *b == b')')
        .map(|i| &stat[i + 1..])
        .ok_or(io::ErrorKind::InvalidData)?;
    let ticks = std::str::from_utf8(tail)
        .ok()
        .and_then(|v| v.split_ascii_whitespace().nth(19)?.parse::<u64>().ok())
        .ok_or(io::ErrorKind::InvalidData)?;
    static BOOT: OnceLock<u64> = OnceLock::new();
    let boot = *BOOT.get_or_init(|| {
        let id = fs::read("/proc/sys/kernel/random/boot_id")
            .unwrap_or_else(|_| Uuid::new_v4().as_bytes().to_vec());
        u64::from_ne_bytes(Sha256::digest(id)[..8].try_into().unwrap())
    });
    Ok(ticks ^ boot)
}

pub(super) fn process(pid: u32) -> io::Result<Process> {
    let born = started(pid)?;
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let meta = fs::metadata(&path)?;
    if !meta.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Process {
        pid,
        born,
        path,
        image: Stamp::of(&meta),
    })
}

pub(super) fn open_image(p: &Process) -> io::Result<File> {
    // Only follow the kernel-provided exe descriptor, never a user-supplied path.
    File::open(&p.path)
}

pub(super) fn peer(line: &str) -> Option<(u64, IpAddr)> {
    let mut fields = line.split_ascii_whitespace();
    let raw = fields.nth(2)?.split_once(':')?.0;
    if fields.next()? != "01" {
        return None;
    }
    let inode = fields.nth(5)?.parse().ok()?;
    if inode == 0 || !raw.is_ascii() {
        return None;
    }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match raw.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(raw)?)),
        32 => {
            let mut bytes = [0; 16];
            for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&word(&raw[8 * i..8 * i + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some((inode, ip))
}

pub(super) fn connections(
    processes: &[Process],
    watch: &HashSet<IpAddr>,
    health: &mut DetectionHealth,
) -> io::Result<Peers> {
    let mut wanted = HashMap::new();
    let mut sources = 0;
    for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        let Ok(file) = File::open(table) else {
            problem(health);
            continue;
        };
        sources += 1;
        for (i, line) in BufReader::new(file).lines().skip(1).enumerate() {
            if i >= MAX_SOCKETS {
                problem(health);
                break;
            }
            if let Some((inode, ip)) = peer(&line?) {
                health.last_connection_at = Some(Utc::now());
                if watch.contains(&ip) {
                    wanted.insert(inode, ip);
                }
            }
        }
    }
    if sources == 0 {
        return Err(io::ErrorKind::NotFound.into());
    }
    let mut result = Peers::new();
    if wanted.is_empty() {
        return Ok(result);
    }
    let mut budget = 262144;
    for p in processes {
        let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", p.pid)) else {
            health.partial = Some(true);
            continue;
        };
        for fd in fds.flatten() {
            if budget == 0 {
                problem(health);
                return Ok(result);
            }
            budget -= 1;
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = link.to_str().and_then(|s| {
                s.strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()
            }) else {
                continue;
            };
            if let Some(ip) = wanted.get(&inode) {
                result.entry(p.pid).or_default().insert(*ip);
            }
        }
    }
    Ok(result)
}
