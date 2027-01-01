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

// XNU <sys/proc_info.h> ABI subset for direct libproc TCP socket enumeration on macOS.
const PROC_PIDFDSOCKETINFO: i32 = 3;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_ESTABLISHED: i32 = 4;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VInfoStat {
    vst_dev: u32,
    vst_mode: u16,
    vst_nlink: u16,
    vst_ino: u64,
    vst_uid: u32,
    vst_gid: u32,
    vst_atime: i64,
    vst_atimensec: i64,
    vst_mtime: i64,
    vst_mtimensec: i64,
    vst_ctime: i64,
    vst_ctimensec: i64,
    vst_birthtime: i64,
    vst_birthtimensec: i64,
    vst_size: i64,
    vst_blocks: i64,
    vst_blksize: i32,
    vst_flags: u32,
    vst_gen: u32,
    vst_rdev: u32,
    vst_qspare: [i64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockBufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: i16,
    sbi_timeo: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct In4Tail {
    in4_tos: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct In6Tail {
    in6_hlim: u8,
    in6_cksum: i32,
    in6_ifindex: u16,
    in6_hops: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InSockInfo {
    insi_fport: i32,
    insi_lport: i32,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    rfu_1: u32,
    insi_faddr: [u8; 16],
    insi_laddr: [u8; 16],
    insi_v4: In4Tail,
    insi_v6: In6Tail,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TcpSockInfo {
    tcpsi_ini: InSockInfo,
    tcpsi_state: i32,
    tcpsi_timer: [i32; 4],
    tcpsi_mss: i32,
    tcpsi_flags: u32,
    rfu_1: u32,
    tcpsi_tp: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
union SocketProto {
    pri_tcp: TcpSockInfo,
    _pad: [u8; 528],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketInfo {
    soi_stat: VInfoStat,
    soi_so: u64,
    soi_pcb: u64,
    soi_type: i32,
    soi_protocol: i32,
    soi_family: i32,
    soi_options: i16,
    soi_linger: i16,
    soi_state: i16,
    soi_qlen: i16,
    soi_incqlen: i16,
    soi_qlimit: i16,
    soi_timeo: i16,
    soi_error: u16,
    soi_oobmark: u32,
    soi_rcv: SockBufInfo,
    soi_snd: SockBufInfo,
    soi_kind: i32,
    rfu_1: u32,
    soi_proto: SocketProto,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: SocketInfo,
}

const _: () = assert!(std::mem::size_of::<ProcFileInfo>() == 24);
const _: () = assert!(std::mem::size_of::<VInfoStat>() == 136);
const _: () = assert!(std::mem::size_of::<SockBufInfo>() == 24);
const _: () = assert!(std::mem::size_of::<InSockInfo>() == 80);
const _: () = assert!(std::mem::size_of::<TcpSockInfo>() == 120);
const _: () = assert!(std::mem::size_of::<SocketInfo>() == 768);
const _: () = assert!(std::mem::size_of::<SocketFdInfo>() == 792);

fn extract_established_tcp_peer(info: &SocketFdInfo) -> Option<IpAddr> {
    if info.psi.soi_kind != SOCKINFO_TCP {
        return None;
    }
    // SAFETY: `soi_kind == SOCKINFO_TCP` guarantees `pri_tcp` is the active union member.
    let tcp = unsafe { info.psi.soi_proto.pri_tcp };
    if tcp.tcpsi_state != TSI_S_ESTABLISHED || tcp.tcpsi_ini.insi_fport == 0 {
        return None;
    }
    if (tcp.tcpsi_ini.insi_vflag & INI_IPV4) != 0 {
        let addr = std::net::Ipv4Addr::new(
            tcp.tcpsi_ini.insi_faddr[12],
            tcp.tcpsi_ini.insi_faddr[13],
            tcp.tcpsi_ini.insi_faddr[14],
            tcp.tcpsi_ini.insi_faddr[15],
        );
        if addr.is_unspecified() {
            None
        } else {
            Some(IpAddr::V4(addr))
        }
    } else if (tcp.tcpsi_ini.insi_vflag & INI_IPV6) != 0 {
        let addr = std::net::Ipv6Addr::from(tcp.tcpsi_ini.insi_faddr);
        if addr.is_unspecified() {
            None
        } else {
            Some(IpAddr::V6(addr).to_canonical())
        }
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
pub(super) fn connections(
    processes: &[Process],
    watch: &HashSet<IpAddr>,
    health: &mut DetectionHealth,
) -> io::Result<Peers> {
    use std::mem::{MaybeUninit, size_of};
    let mut result = Peers::new();
    let mut inspected_sockets = 0usize;
    let mut fds: Vec<libc::proc_fdinfo> = Vec::new();
    let fd_size = size_of::<libc::proc_fdinfo>();
    let sock_info_size = size_of::<SocketFdInfo>() as i32;

    for proc_entry in processes {
        let pid = proc_entry.pid as i32;
        // SAFETY: passing null buffer asks libproc for the required byte count for this pid.
        let needed_bytes =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if needed_bytes <= 0 {
            continue;
        }
        let max_entries = (needed_bytes as usize / fd_size).min(MAX_SOCKETS);
        fds.clear();
        fds.resize(
            max_entries,
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            },
        );
        let buf_bytes = (fds.len() * fd_size) as i32;
        // SAFETY: `fds` has exact capacity `buf_bytes` bytes writable for libproc.
        let written_bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                buf_bytes,
            )
        };
        if written_bytes <= 0 {
            continue;
        }
        let count = (written_bytes as usize / fd_size).min(fds.len());
        for fd in &fds[..count] {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            if inspected_sockets >= MAX_SOCKETS {
                problem(health);
                return Ok(result);
            }
            inspected_sockets += 1;
            let mut info = MaybeUninit::<SocketFdInfo>::uninit();
            // SAFETY: only read `info` after libproc writes the full `SocketFdInfo` struct.
            let got = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    info.as_mut_ptr().cast(),
                    sock_info_size,
                )
            };
            if got != sock_info_size {
                continue;
            }
            let info = unsafe { info.assume_init() };
            if let Some(ip) = extract_established_tcp_peer(&info) {
                health.last_connection_at = Some(Utc::now());
                if watch.contains(&ip) {
                    result.entry(proc_entry.pid).or_default().insert(ip);
                }
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_socket_fd_info() -> SocketFdInfo {
        // SAFETY: all fields in the XNU C structs are valid when zero-initialized.
        unsafe { std::mem::zeroed() }
    }

    #[test]
    fn extract_peer_accepts_ipv4_and_canonicalizes_ipv4_mapped_ipv6() {
        let mut v4 = zero_socket_fd_info();
        v4.psi.soi_kind = SOCKINFO_TCP;
        unsafe {
            v4.psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
            v4.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 443;
            v4.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV4;
            v4.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr[12..16]
                .copy_from_slice(&[198, 51, 100, 7]);
        }
        assert_eq!(
            extract_established_tcp_peer(&v4),
            Some("198.51.100.7".parse().unwrap())
        );

        let mut v6 = zero_socket_fd_info();
        v6.psi.soi_kind = SOCKINFO_TCP;
        let mapped =
            std::net::Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 9]);
        unsafe {
            v6.psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
            v6.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 8443;
            v6.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV6;
            v6.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr = mapped.octets();
        }
        assert_eq!(
            extract_established_tcp_peer(&v6),
            Some("198.51.100.9".parse().unwrap())
        );
    }

    #[test]
    fn extract_peer_ignores_listeners_non_tcp_and_unspecified() {
        let mut listener = zero_socket_fd_info();
        listener.psi.soi_kind = SOCKINFO_TCP;
        unsafe {
            listener.psi.soi_proto.pri_tcp.tcpsi_state = 1; // TSI_S_LISTEN
            listener.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 443;
            listener.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV4;
            listener.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr[12..16]
                .copy_from_slice(&[1, 1, 1, 1]);
        }
        assert_eq!(extract_established_tcp_peer(&listener), None);

        let mut no_port = zero_socket_fd_info();
        no_port.psi.soi_kind = SOCKINFO_TCP;
        unsafe {
            no_port.psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
            no_port.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 0;
            no_port.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV4;
            no_port.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr[12..16]
                .copy_from_slice(&[1, 1, 1, 1]);
        }
        assert_eq!(extract_established_tcp_peer(&no_port), None);

        let mut non_tcp = zero_socket_fd_info();
        non_tcp.psi.soi_kind = 1; // SOCKINFO_IN (UDP/raw)
        unsafe {
            non_tcp.psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
            non_tcp.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 53;
            non_tcp.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV4;
            non_tcp.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr[12..16]
                .copy_from_slice(&[1, 1, 1, 1]);
        }
        assert_eq!(extract_established_tcp_peer(&non_tcp), None);

        let mut unspecified = zero_socket_fd_info();
        unspecified.psi.soi_kind = SOCKINFO_TCP;
        unsafe {
            unspecified.psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
            unspecified.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport = 443;
            unspecified.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag = INI_IPV4;
        }
        assert_eq!(extract_established_tcp_peer(&unspecified), None);
    }
}
