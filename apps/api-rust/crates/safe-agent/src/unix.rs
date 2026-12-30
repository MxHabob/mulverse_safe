//! Foreground service for systemd / launchd. The network actuator is a separate
//! privileged service. Only verified, time-limited policy actions can reach it.
use super::*;
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
};

#[cfg(target_os = "linux")]
const SOCKET: &str = "/run/mulverse-safe/response.sock";
#[cfg(target_os = "macos")]
const SOCKET: &str = "/private/var/run/mulverse-safe/response.sock";

pub fn service(path: &Path) -> Result<(), ()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || ![0, unsafe { libc::geteuid() }].contains(&meta.uid())
    {
        return Err(());
    }
    let cfg = Config::read(&mut file)?;
    cfg.endpoint()?;
    cfg.trust()?;
    if !cfg
        .detection
        .as_ref()
        .is_some_and(|rules| rules.valid_native())
    {
        return Err(());
    }
    let firewall = Actuator {
        management: SocketAddr::new(
            cfg.management_ip,
            cfg.endpoint()?.port_or_known_default().ok_or(())?,
        ),
        device: cfg.device_id,
        active: None,
    };
    if cfg.enforce {
        firewall.validate_path()?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    runtime.block_on(async {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).map_err(|_| ())?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| ())?;
        tokio::spawn(async move {
            tokio::select! { _=term.recv()=>(), _=interrupt.recv()=>() }
            STOP.store(true, Ordering::Release);
        });
        run(cfg, firewall, false).await
    })
}

struct Actuator {
    management: SocketAddr,
    device: Uuid,
    active: Option<(UnixStream, Uuid)>,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request<'a> {
    Apply {
        device: Uuid,
        management: SocketAddr,
        command: &'a Command,
    },
    Check {
        command_id: Uuid,
    },
    Clear {
        command_id: Uuid,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    command_id: Uuid,
    outcome: Outcome,
}

impl Actuator {
    fn validate_path(&self) -> Result<(), ()> {
        use std::os::unix::fs::FileTypeExt;
        let path = Path::new(SOCKET);
        let dir = path.parent().ok_or(())?;
        let meta = dir.symlink_metadata().map_err(|_| ())?;
        let socket = path.symlink_metadata().map_err(|_| ())?;
        if !meta.is_dir()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || !socket.file_type().is_socket()
            || socket.uid() != 0
            || socket.mode() & 0o007 != 0
        {
            return Err(());
        }
        Ok(())
    }
    fn exchange(
        mut stream: &UnixStream,
        request: Request<'_>,
        id: Uuid,
        expected: Outcome,
    ) -> Result<(), ()> {
        let end = Instant::now() + Duration::from_millis(350);
        let mut message = serde_json::to_vec(&request).map_err(|_| ())?;
        message.push(b'\n');
        stream
            .set_write_timeout(Some(Duration::from_millis(300)))
            .map_err(|_| ())?;
        stream.write_all(&message).map_err(|_| ())?;
        let mut bytes = [0; 512];
        let mut used = 0;
        loop {
            stream
                .set_read_timeout(Some(end.checked_duration_since(Instant::now()).ok_or(())?))
                .map_err(|_| ())?;
            let n = stream.read(&mut bytes[used..]).map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            used += n;
            if bytes[used - 1] == b'\n' {
                break;
            }
        }
        let reply: Reply = serde_json::from_slice(&bytes[..used]).map_err(|_| ())?;
        if reply.command_id != id || reply.outcome != expected {
            return Err(());
        }
        Ok(())
    }
}

impl Firewall for Actuator {
    fn install(&mut self, command: &Command) -> Result<(), ()> {
        self.validate_path()?;
        let stream = UnixStream::connect(SOCKET).map_err(|_| ())?;
        Self::exchange(
            &stream,
            Request::Apply {
                device: self.device,
                management: self.management,
                command,
            },
            command.id,
            Outcome::FiltersInstalled,
        )?;
        self.active = Some((stream, command.id));
        Ok(())
    }
    fn healthy(&self) -> bool {
        self.active.as_ref().is_some_and(|(stream, id)| {
            Self::exchange(
                stream,
                Request::Check { command_id: *id },
                *id,
                Outcome::FiltersInstalled,
            )
            .is_ok()
        })
    }
    fn clear(&mut self) -> Result<(), ()> {
        if let Some((stream, id)) = self.active.take() {
            Self::exchange(
                &stream,
                Request::Clear { command_id: id },
                id,
                Outcome::Released,
            )?;
        }
        Ok(())
    }
}
