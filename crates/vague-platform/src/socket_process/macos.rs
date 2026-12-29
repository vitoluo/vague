#[cfg(target_os = "macos")]
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::io;
#[cfg(target_os = "macos")]
use std::mem::{offset_of, size_of};
#[cfg(target_os = "macos")]
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::LocalUdpEndpoints;
#[cfg(target_os = "macos")]
use super::{BatchMatcher, ProcessIdentity, SocketQuery, extract_file_name, is_valid_name};

#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
#[cfg(target_os = "macos")]
const SOCKINFO_IN: libc::c_int = 1;
#[cfg(target_os = "macos")]
const SOCKINFO_TCP: libc::c_int = 2;
#[cfg(target_os = "macos")]
const INI_IPV4: u8 = 0x1;
#[cfg(target_os = "macos")]
const INI_IPV6: u8 = 0x2;

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct InSockInfo {
    insi_fport: libc::c_int,
    insi_lport: libc::c_int,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    _pad0: [u8; 2],
    rfu_1: u32,
    insi_faddr: [u8; 16],
    insi_laddr: [u8; 16],
    _tail: [u8; 16],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SocketFdInfo {
    _pfi_and_psi_head: [u8; 180],
    soi_protocol: libc::c_int,
    soi_family: libc::c_int,
    _psi_mid: [u8; 68],
    soi_kind: libc::c_int,
    _rfu_1: u32,
    pri_in: InSockInfo,
    _pri_tail: [u8; 448],
}

#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<InSockInfo>() == 80);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(InSockInfo, insi_fport) == 0);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(InSockInfo, insi_lport) == 4);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(InSockInfo, insi_vflag) == 24);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(InSockInfo, insi_faddr) == 32);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(InSockInfo, insi_laddr) == 48);
#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<SocketFdInfo>() == 792);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(SocketFdInfo, soi_protocol) == 180);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(SocketFdInfo, soi_family) == 184);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(SocketFdInfo, soi_kind) == 256);
#[cfg(target_os = "macos")]
const _: () = assert!(offset_of!(SocketFdInfo, pri_in) == 264);

/// 枚举 macOS 当前全部活跃本地 UDP 绑定端点。
#[cfg(target_os = "macos")]
pub(super) fn list_local_udp_endpoints() -> io::Result<LocalUdpEndpoints> {
    let mut size: libc::size_t = 0;
    let name = c"net.inet.udp.pcblist_n";
    let mut buffer = Vec::new();
    for _ in 0..8 {
        // SAFETY: `name` 为有效的 NUL 结尾 C 字符串，输出缓冲传空仅查询所需字节数。
        if unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if size == 0 {
            return Ok(LocalUdpEndpoints::default());
        }
        let alloc_size = size.saturating_add(size / 4).saturating_add(256);
        buffer.resize(alloc_size, 0u8);
        let mut actual_size = alloc_size;
        // SAFETY: `buffer` 容量等于 `actual_size`，`name` 为有效 NUL 结尾 C 字符串。
        if unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut actual_size,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            buffer.truncate(actual_size);
            return parse_macos_udp_pcblist_n(&buffer);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Err(io::Error::other("读取 macOS UDP PCB 表缓冲区重试超限"))
}

pub(crate) fn parse_macos_udp_pcblist_n(bytes: &[u8]) -> io::Result<LocalUdpEndpoints> {
    const XSO_INPCB_KIND: u32 = 0x10;
    const INP_IPV4: u8 = 0x1;
    const INP_IPV6: u8 = 0x2;
    const XINPGEN_SIZE: usize = 24;
    const XINPCB_N_MIN_LEN: usize = 80;

    let header_len = bytes
        .first_chunk::<4>()
        .filter(|_| bytes.len() >= XINPGEN_SIZE)
        .map(|&header_bytes| u32::from_ne_bytes(header_bytes) as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "macOS pcblist_n 数据长度不足"))?;
    if header_len < XINPGEN_SIZE || header_len > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "macOS pcblist_n 头部长度无效",
        ));
    }

    let mut endpoints = Vec::new();
    let mut offset = header_len;
    while let Some(&[b0, b1, b2, b3, k0, k1, k2, k3]) =
        bytes.get(offset..).and_then(|s| s.first_chunk::<8>())
    {
        let rec_len = u32::from_ne_bytes([b0, b1, b2, b3]) as usize;
        let kind = u32::from_ne_bytes([k0, k1, k2, k3]);
        if rec_len <= XINPGEN_SIZE {
            break;
        }
        let Some(rec_end) = offset.checked_add(rec_len) else {
            break;
        };
        let Some(record) = bytes.get(offset..rec_end) else {
            break;
        };
        if kind == XSO_INPCB_KIND
            && rec_len >= XINPCB_N_MIN_LEN
            && let (Some(&[p0, p1]), Some(&vflag), Some(&addr)) = (
                record.get(18..).and_then(|s| s.first_chunk::<2>()),
                record.get(44),
                record.get(64..).and_then(|s| s.first_chunk::<16>()),
            )
        {
            let local_port = u16::from_be_bytes([p0, p1]);
            if (vflag & INP_IPV6) != 0 {
                endpoints.push((IpAddr::V6(Ipv6Addr::from(addr)), local_port));
            } else if (vflag & INP_IPV4) != 0 {
                let ipv4 = Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15]);
                endpoints.push((IpAddr::V4(ipv4), local_port));
            }
        }
        let step = (rec_len + 7) & !7;
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    Ok(LocalUdpEndpoints::from_endpoints(endpoints))
}

/// 原生遍历 macOS 进程及 socket FD 匹配本批端点，仅对命中 PID 调用 proc_pidpath 获取完整路径。
#[cfg(target_os = "macos")]
pub(super) fn lookup_socket_processes(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    let mut matcher = BatchMatcher::<i32>::new(queries);
    let pids = list_all_pids()?;
    let mut fds_buf: Vec<libc::proc_fdinfo> = Vec::new();

    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if matcher.all_exact_matched() {
            break;
        }
        if !fill_pid_fds(pid, &mut fds_buf) {
            continue;
        }

        for fd_info in &fds_buf {
            if fd_info.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            // SAFETY: `SocketFdInfo` 为 `#[repr(C)]` 纯字节 POD 布局，全零初始化有效。
            let mut sock_info: SocketFdInfo = unsafe { std::mem::zeroed() };
            // SAFETY: `sock_info` 为栈上独占可写缓冲区，传入尺寸精确等于 `size_of::<SocketFdInfo>()`。
            let ret = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd_info.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    (&raw mut sock_info).cast(),
                    size_of::<SocketFdInfo>() as libc::c_int,
                )
            };
            if ret < size_of::<SocketFdInfo>() as libc::c_int {
                continue;
            }
            if sock_info.soi_family != libc::AF_INET && sock_info.soi_family != libc::AF_INET6 {
                continue;
            }
            if sock_info.soi_kind != SOCKINFO_TCP && sock_info.soi_kind != SOCKINFO_IN {
                continue;
            }

            let ini = &sock_info.pri_in;
            let Some((local, remote)) = extract_endpoints(ini) else {
                continue;
            };
            match sock_info.soi_protocol {
                libc::IPPROTO_TCP => {
                    matcher.record_tcp(local, remote, pid);
                    if matcher.all_exact_matched() {
                        break;
                    }
                }
                libc::IPPROTO_UDP => {
                    matcher.record_udp(local, pid);
                    if matcher.all_exact_matched() {
                        break;
                    }
                }
                _ => {}
            }
        }
    }

    let matched_pids = matcher.finish();
    let mut resolved: HashMap<i32, Option<ProcessIdentity>> = HashMap::new();
    Ok(matched_pids
        .into_iter()
        .map(|maybe_pid| {
            let pid = maybe_pid?;
            resolved
                .entry(pid)
                .or_insert_with(|| resolve_process_identity(pid))
                .clone()
        })
        .collect())
}

#[cfg(target_os = "macos")]
fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
    // SAFETY: 缓冲传空指针与长度 0，仅估算活跃 PID 数量。
    let mut estimate = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if estimate < 0 {
        return Err(io::Error::last_os_error());
    }
    if estimate == 0 {
        return Ok(Vec::new());
    }

    for _ in 0..4 {
        let capacity = (estimate as usize)
            .saturating_add(estimate as usize / 4)
            .saturating_add(64);
        let mut pids = vec![0 as libc::pid_t; capacity];
        let byte_cap = capacity.saturating_mul(size_of::<libc::pid_t>());
        let Ok(byte_cap_i32) = libc::c_int::try_from(byte_cap) else {
            return Err(io::Error::other("macOS PID 缓冲区大小溢出"));
        };
        // SAFETY: `pids` 可写容量按字节不小于 `byte_cap_i32`。
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), byte_cap_i32) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count < capacity {
            pids.truncate(count);
            return Ok(pids);
        }
        estimate = count as libc::c_int;
    }

    Err(io::Error::other("枚举 macOS 活跃 PID 缓冲区重试超限"))
}

#[cfg(target_os = "macos")]
fn fill_pid_fds(pid: libc::pid_t, fds_buf: &mut Vec<libc::proc_fdinfo>) -> bool {
    // SAFETY: 缓冲传空指针与长度 0，仅查询 `PROC_PIDLISTFDS` 所需字节数。
    let required_bytes =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if required_bytes <= 0 {
        return false;
    }
    let fd_size = size_of::<libc::proc_fdinfo>();
    let estimated_count = (required_bytes as usize / fd_size).saturating_add(16);
    fds_buf.resize(
        estimated_count,
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        },
    );
    let Ok(byte_cap) = libc::c_int::try_from(fds_buf.len().saturating_mul(fd_size)) else {
        return false;
    };
    // SAFETY: `fds_buf` 可写容量按字节不小于 `byte_cap`。
    let actual_bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds_buf.as_mut_ptr().cast(),
            byte_cap,
        )
    };
    if actual_bytes <= 0 {
        return false;
    }
    let count = (actual_bytes as usize / fd_size).min(fds_buf.len());
    fds_buf.truncate(count);
    true
}

#[cfg(target_os = "macos")]
fn extract_endpoints(ini: &InSockInfo) -> Option<(SocketAddr, SocketAddr)> {
    let local_port = u16::from_be(ini.insi_lport as u16);
    let remote_port = u16::from_be(ini.insi_fport as u16);
    if (ini.insi_vflag & INI_IPV6) != 0 {
        let local_ip = IpAddr::V6(Ipv6Addr::from(ini.insi_laddr));
        let remote_ip = IpAddr::V6(Ipv6Addr::from(ini.insi_faddr));
        Some((
            SocketAddr::new(local_ip, local_port),
            SocketAddr::new(remote_ip, remote_port),
        ))
    } else if (ini.insi_vflag & INI_IPV4) != 0 {
        let local_ip = IpAddr::V4(Ipv4Addr::new(
            ini.insi_laddr[12],
            ini.insi_laddr[13],
            ini.insi_laddr[14],
            ini.insi_laddr[15],
        ));
        let remote_ip = IpAddr::V4(Ipv4Addr::new(
            ini.insi_faddr[12],
            ini.insi_faddr[13],
            ini.insi_faddr[14],
            ini.insi_faddr[15],
        ));
        Some((
            SocketAddr::new(local_ip, local_port),
            SocketAddr::new(remote_ip, remote_port),
        ))
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn resolve_process_identity(pid: libc::pid_t) -> Option<ProcessIdentity> {
    let mut path_buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `path_buf` 容量为 `PROC_PIDPATHINFO_MAXSIZE` 字节且可写。
    let len =
        unsafe { libc::proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32) };
    if len > 0
        && let Some(path_slice) = path_buf.get(..len as usize)
        && let Ok(full_path) = std::str::from_utf8(path_slice)
        && let Some(name) = extract_file_name(full_path)
    {
        return Some(ProcessIdentity {
            pid: pid as u32,
            name,
            path: Some(full_path.to_owned()),
        });
    }

    // SAFETY: `libc::proc_bsdinfo` 为纯 C POD 结构体，全零初始化有效。
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: `bsd` 为栈上独占可写缓冲区，传入尺寸精确等于 `size_of::<libc::proc_bsdinfo>()`。
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut bsd).cast(),
            size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret < size_of::<libc::proc_bsdinfo>() as libc::c_int {
        return None;
    }

    let name = read_c_char_array(&bsd.pbi_name)
        .filter(|name| is_valid_name(name))
        .or_else(|| read_c_char_array(&bsd.pbi_comm).filter(|name| is_valid_name(name)))?;

    Some(ProcessIdentity {
        pid: pid as u32,
        name,
        path: None,
    })
}

#[cfg(target_os = "macos")]
fn read_c_char_array(chars: &[libc::c_char]) -> Option<String> {
    // SAFETY: `chars` 为存活的 `c_char`（单字节）切片，按等长重解释为 `&[u8]` 只读切片。
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(chars.as_ptr().cast::<u8>(), chars.len()) };
    let cstr = CStr::from_bytes_until_nul(bytes).ok()?;
    let text = cstr.to_str().ok()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}
