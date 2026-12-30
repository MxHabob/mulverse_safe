use super::*;

#[cfg(target_os = "macos")]
pub(super) const SOURCE: Collector = Collector::Macos;

#[cfg(target_os = "macos")]
pub(super) fn pids() -> io::Result<Vec<u32>> {
    let mut ids = vec![0u32; MAX_PROCESSES];
    // SAFETY: libproc receives a writable pid_t array and its length in bytes.
    let count = unsafe {
        libc::proc_listallpids(
            ids.as_mut_ptr().cast(),
            std::mem::size_of_val(&ids[..]) as i32,
        )
    };
    if count <= 0 {
        return Err(io::Error::last_os_error());
    }
    ids.truncate(count as usize);
    ids.retain(|pid| *pid > 0 && *pid <= i32::MAX as u32);
    Ok(ids)
}

#[cfg(target_os = "macos")]
pub(super) fn process(pid: u32) -> io::Result<Process> {
    use std::{
        mem::{MaybeUninit, size_of},
        os::unix::ffi::OsStringExt,
    };
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let len = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: only consume the BSD process record after a complete write.
    if unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        )
    } != len
    {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let born = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec;
    let mut bytes = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buffer has the exact length provided to proc_pidpath.
    let n =
        unsafe { libc::proc_pidpath(pid as i32, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(n as usize);
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || !path.is_absolute() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Process {
        pid,
        born,
        path,
        image: Stamp::of(&meta),
    })
}

#[cfg(target_os = "macos")]
pub(super) fn open_image(p: &Process) -> io::Result<File> {
    // A path replaced after the process started cannot attest to its execution.
    let (sec, nsec) = p.image.changed;
    if i128::from(sec) * 1_000_000 + i128::from(nsec) / 1000 > i128::from(p.born) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    protected(&p.path)
}

// Machine-readable lsof fields. Only TCP peers are accepted, never hostnames or listeners.
pub(super) fn parse(fields: &str, watch: &HashSet<IpAddr>, health: &mut DetectionHealth) -> Peers {
    let mut pid = None;
    let mut result = Peers::new();
    for (index, line) in fields.lines().enumerate() {
        if index >= MAX_SOCKETS {
            problem(health);
            break;
        }
        if let Some(value) = line.strip_prefix('p') {
            pid = value.parse::<u32>().ok().filter(|p| *p != 0);
        } else if let Some(owner) = pid
            && let Some((_, remote)) = line
                .strip_prefix('n')
                .and_then(|text| text.split_once("->"))
            && let Ok(peer) = remote.parse::<std::net::SocketAddr>()
        {
            health.last_connection_at = Some(Utc::now());
            let ip = peer.ip().to_canonical();
            if watch.contains(&ip) {
                result.entry(owner).or_default().insert(ip);
            }
        }
    }
    result
}

#[cfg(target_os = "macos")]
pub(super) fn connections(
    _: &[Process],
    watch: &HashSet<IpAddr>,
    health: &mut DetectionHealth,
) -> io::Result<Peers> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    const LIMIT: u64 = 8 * 1024 * 1024;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(4), async {
            let mut child = tokio::process::Command::new("/usr/sbin/lsof")
                .args(["-nP", "-a", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"])
                .env_clear()
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let mut data = String::new();
            let mut errors = Vec::new();
            let mut out = child
                .stdout
                .take()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .take(LIMIT + 1);
            let mut err = child
                .stderr
                .take()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .take(16384);
            tokio::try_join!(out.read_to_string(&mut data), err.read_to_end(&mut errors))?;
            if data.len() > LIMIT as usize || errors.len() >= 16384 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let status = child.wait().await?;
            if !errors.is_empty() {
                problem(health);
            }
            if !(status.success()
                || (status.code() == Some(1) && data.is_empty() && errors.is_empty()))
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(parse(&data, watch, health))
        })
        .await?
    })
}
