#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_os = "linux")]
use super::{BatchMatcher, LocalUdpEndpoints, ProcessIdentity, SocketQuery};
use super::{extract_file_name, is_valid_name};

#[cfg(target_os = "linux")]
const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
#[cfg(target_os = "linux")]
const NLM_F_REQUEST: u16 = 0x01;
#[cfg(target_os = "linux")]
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 0x02;
const NLMSG_DONE: u16 = 0x03;

const LINUX_AF_INET: u8 = 2;
const LINUX_AF_INET6: u8 = 10;
const LINUX_ENOENT: i32 = 2;
#[cfg(target_os = "linux")]
const IPPROTO_TCP: u8 = 6;
#[cfg(target_os = "linux")]
const IPPROTO_UDP: u8 = 17;

#[cfg(target_os = "linux")]
const _: () = assert!(LINUX_ENOENT == libc::ENOENT);

#[cfg(target_os = "linux")]
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct NlMsgHdr {
    pub(crate) nlmsg_len: u32,
    pub(crate) nlmsg_type: u16,
    pub(crate) nlmsg_flags: u16,
    pub(crate) nlmsg_seq: u32,
    pub(crate) nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct NlMsgErr {
    pub(crate) error: i32,
    pub(crate) msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct InetDiagSockId {
    pub(crate) idiag_sport: [u8; 2],
    pub(crate) idiag_dport: [u8; 2],
    pub(crate) idiag_src: [u8; 16],
    pub(crate) idiag_dst: [u8; 16],
    pub(crate) idiag_if: u32,
    pub(crate) idiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct InetDiagReqV2 {
    pub(crate) sdiag_family: u8,
    pub(crate) sdiag_protocol: u8,
    pub(crate) idiag_ext: u8,
    pub(crate) pad: u8,
    pub(crate) idiag_states: u32,
    pub(crate) id: InetDiagSockId,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct InetDiagMsg {
    pub(crate) idiag_family: u8,
    pub(crate) idiag_state: u8,
    pub(crate) idiag_timer: u8,
    pub(crate) idiag_retrans: u8,
    pub(crate) id: InetDiagSockId,
    pub(crate) idiag_expires: u32,
    pub(crate) idiag_rqueue: u32,
    pub(crate) idiag_wqueue: u32,
    pub(crate) idiag_uid: u32,
    pub(crate) idiag_inode: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockDiagRequest {
    hdr: NlMsgHdr,
    req: InetDiagReqV2,
}

const _: () = assert!(size_of::<NlMsgHdr>() == 16);
const _: () = assert!(size_of::<NlMsgErr>() == 20);
const _: () = assert!(size_of::<InetDiagSockId>() == 48);
const _: () = assert!(size_of::<InetDiagReqV2>() == 56);
const _: () = assert!(size_of::<InetDiagMsg>() == 72);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<SockDiagRequest>() == 72);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DiagSocketEntry {
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
    pub(crate) uid: u32,
    pub(crate) inode: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParsedNetlinkBatch {
    pub(crate) entries: Vec<DiagSocketEntry>,
    pub(crate) done: bool,
    pub(crate) ack: bool,
    pub(crate) enoent: bool,
}

/// 枚举 Linux 当前全部活跃本地 UDP 绑定端点。
#[cfg(target_os = "linux")]
pub(super) fn list_local_udp_endpoints() -> io::Result<LocalUdpEndpoints> {
    let sock = open_diag_socket()?;
    let mut endpoints = Vec::new();
    for entry in query_udp_dump(&sock, LINUX_AF_INET)? {
        endpoints.push((entry.local.ip(), entry.local.port()));
    }
    for entry in query_udp_dump(&sock, LINUX_AF_INET6)? {
        endpoints.push((entry.local.ip(), entry.local.port()));
    }
    Ok(LocalUdpEndpoints::from_endpoints(endpoints))
}

/// 通过 NETLINK_SOCK_DIAG 与两轮 /proc 扫描批量反查目标端点进程信息。
#[cfg(target_os = "linux")]
pub(super) fn lookup_socket_processes(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    let mut matcher = BatchMatcher::<(u32, u32)>::new(queries);
    let sock = open_diag_socket()?;

    for ((l_ip, l_port), (r_ip, r_port)) in matcher.ipv4_tcp_tuples() {
        let mut req = build_tcp_v4_req(l_ip, l_port, r_ip, r_port);
        let mut entries = query_diag_exact(&sock, &req)?;
        if entries.is_empty() {
            req = build_tcp_v6_req(l_ip.to_ipv6_mapped(), l_port, r_ip.to_ipv6_mapped(), r_port);
            entries = query_diag_exact(&sock, &req)?;
        }
        for entry in entries {
            if entry.inode != 0 {
                matcher.record_tcp(entry.local, entry.remote, (entry.inode, entry.uid));
            }
        }
    }

    for ((l_ip, l_port), (r_ip, r_port)) in matcher.ipv6_tcp_tuples() {
        let req = build_tcp_v6_req(l_ip, l_port, r_ip, r_port);
        for entry in query_diag_exact(&sock, &req)? {
            if entry.inode != 0 {
                matcher.record_tcp(entry.local, entry.remote, (entry.inode, entry.uid));
            }
        }
    }

    if matcher.has_ipv4_udp() {
        for entry in query_udp_dump(&sock, LINUX_AF_INET)? {
            if entry.inode != 0 {
                matcher.record_udp(entry.local, (entry.inode, entry.uid));
            }
        }
    }

    if matcher.has_ipv6_udp() || matcher.has_unmatched_ipv4_udp_for_v6_fallback() {
        for entry in query_udp_dump(&sock, LINUX_AF_INET6)? {
            if entry.inode != 0 {
                matcher.record_udp(entry.local, (entry.inode, entry.uid));
            }
        }
    }

    let matched_sockets = matcher.finish();
    let mut target_inodes = HashSet::new();
    let mut target_uids = HashSet::new();
    for item in &matched_sockets {
        if let Some((inode, uid)) = *item {
            target_inodes.insert(inode);
            target_uids.insert(uid);
        }
    }

    if target_inodes.is_empty() {
        return Ok(vec![None; queries.len()]);
    }

    let inode_to_pid = find_pids_for_inodes(&mut target_inodes, &target_uids);
    let mut resolved: HashMap<u32, Option<ProcessIdentity>> = HashMap::new();
    Ok(matched_sockets
        .into_iter()
        .map(|item| {
            let (inode, _) = item?;
            let pid = *inode_to_pid.get(&inode)?;
            resolved
                .entry(pid)
                .or_insert_with(|| resolve_process_identity(pid))
                .clone()
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn open_diag_socket() -> io::Result<OwnedFd> {
    // SAFETY: 创建 Netlink sock_diag 数据报套接字，参数均为有效常量。
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` 为上方 `socket` 系统调用新返回且尚未包装的拥有型文件描述符。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn build_tcp_v4_req(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> InetDiagReqV2 {
    let mut id = InetDiagSockId {
        idiag_sport: local_port.to_be_bytes(),
        idiag_dport: remote_port.to_be_bytes(),
        idiag_cookie: [u32::MAX; 2],
        ..Default::default()
    };
    if let Some((src, dst)) = id
        .idiag_src
        .first_chunk_mut::<4>()
        .zip(id.idiag_dst.first_chunk_mut::<4>())
    {
        src.copy_from_slice(&local_ip.octets());
        dst.copy_from_slice(&remote_ip.octets());
    }
    InetDiagReqV2 {
        sdiag_family: LINUX_AF_INET,
        sdiag_protocol: IPPROTO_TCP,
        idiag_ext: 0,
        pad: 0,
        idiag_states: u32::MAX,
        id,
    }
}

#[cfg(target_os = "linux")]
fn build_tcp_v6_req(
    local_ip: Ipv6Addr,
    local_port: u16,
    remote_ip: Ipv6Addr,
    remote_port: u16,
) -> InetDiagReqV2 {
    InetDiagReqV2 {
        sdiag_family: LINUX_AF_INET6,
        sdiag_protocol: IPPROTO_TCP,
        idiag_ext: 0,
        pad: 0,
        idiag_states: u32::MAX,
        id: InetDiagSockId {
            idiag_sport: local_port.to_be_bytes(),
            idiag_dport: remote_port.to_be_bytes(),
            idiag_src: local_ip.octets(),
            idiag_dst: remote_ip.octets(),
            idiag_if: 0,
            idiag_cookie: [u32::MAX; 2],
        },
    }
}

#[cfg(target_os = "linux")]
fn query_diag_exact(sock: &OwnedFd, req: &InetDiagReqV2) -> io::Result<Vec<DiagSocketEntry>> {
    send_and_recv_diag(sock, *req, NLM_F_REQUEST, false)
}

#[cfg(target_os = "linux")]
fn query_udp_dump(sock: &OwnedFd, family: u8) -> io::Result<Vec<DiagSocketEntry>> {
    let req = InetDiagReqV2 {
        sdiag_family: family,
        sdiag_protocol: IPPROTO_UDP,
        idiag_ext: 0,
        pad: 0,
        idiag_states: u32::MAX,
        id: InetDiagSockId::default(),
    };
    send_and_recv_diag(sock, req, NLM_F_REQUEST | NLM_F_DUMP, true)
}

#[cfg(target_os = "linux")]
fn send_and_recv_diag(
    sock: &OwnedFd,
    req: InetDiagReqV2,
    flags: u16,
    is_dump: bool,
) -> io::Result<Vec<DiagSocketEntry>> {
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let packet = SockDiagRequest {
        hdr: NlMsgHdr {
            nlmsg_len: size_of::<SockDiagRequest>() as u32,
            nlmsg_type: SOCK_DIAG_BY_FAMILY,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        },
        req,
    };

    // SAFETY: `libc::sockaddr_nl` 为纯 C POD 结构体，全零初始化有效。
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;

    // SAFETY: `SockDiagRequest` 为 `#[repr(C)]` 纯字节布局且无未初始化填充，`packet` 在当前作用域存活。
    let packet_bytes = unsafe {
        std::slice::from_raw_parts(
            (&raw const packet).cast::<u8>(),
            size_of::<SockDiagRequest>(),
        )
    };
    loop {
        // SAFETY: `sock` 为有效 fd，`packet_bytes` 与 `addr` 指针及长度匹配且在调用期间存活。
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                packet_bytes.as_ptr().cast(),
                packet_bytes.len(),
                0,
                (&raw const addr).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break;
    }

    let mut buffer = vec![0u8; 32768];
    let mut entries = Vec::new();
    loop {
        let peeked = loop {
            // SAFETY: `sock` 为有效 fd，`buffer` 为长度 `buffer.len()` 的可写字节缓冲。
            let n = unsafe {
                libc::recv(
                    sock.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_PEEK | libc::MSG_TRUNC,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break n as usize;
        };

        if peeked > buffer.len() {
            buffer.resize(peeked, 0);
        }

        let received = loop {
            // SAFETY: `sock` 为有效 fd，`buffer` 已扩容至足够长度并可写。
            let n = unsafe {
                libc::recv(
                    sock.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break n as usize;
        };

        let Some(packet_slice) = buffer.get(..received) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Netlink 接收长度越界",
            ));
        };
        let parsed = parse_netlink_frames(packet_slice, seq)?;
        if parsed.enoent && !is_dump {
            return Ok(Vec::new());
        }
        entries.extend(parsed.entries);
        if parsed.done {
            break;
        }
        if !is_dump && (!entries.is_empty() || parsed.ack) {
            break;
        }
    }

    Ok(entries)
}

pub(crate) fn parse_netlink_frames(
    bytes: &[u8],
    expected_seq: u32,
) -> io::Result<ParsedNetlinkBatch> {
    let mut entries = Vec::new();
    let mut done = false;
    let mut ack = false;
    let mut enoent = false;
    let mut offset = 0usize;

    while let Some(remaining) = bytes.get(offset..)
        && remaining.len() >= size_of::<NlMsgHdr>()
    {
        // SAFETY: `remaining.len() >= size_of::<NlMsgHdr>()` 已校验，非对齐读取避免对齐假设。
        let hdr = unsafe { std::ptr::read_unaligned(remaining.as_ptr().cast::<NlMsgHdr>()) };
        let msg_len = hdr.nlmsg_len as usize;
        let Some(msg_slice) = remaining.get(..msg_len) else {
            break;
        };
        let Some(payload) = msg_slice.get(size_of::<NlMsgHdr>()..) else {
            break;
        };
        let step = (msg_len + 3) & !3;
        offset = offset.saturating_add(step).min(bytes.len());

        if hdr.nlmsg_seq != expected_seq {
            continue;
        }

        match hdr.nlmsg_type {
            NLMSG_DONE => {
                done = true;
                break;
            }
            NLMSG_ERROR => {
                let Some(&err_bytes) = payload.first_chunk::<4>() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Netlink 错误帧长度不足",
                    ));
                };
                let err_code = i32::from_ne_bytes(err_bytes);
                if err_code == 0 {
                    ack = true;
                    continue;
                }
                let errno = -err_code;
                if errno == LINUX_ENOENT {
                    enoent = true;
                    done = true;
                    break;
                }
                return Err(io::Error::from_raw_os_error(errno));
            }
            SOCK_DIAG_BY_FAMILY => {
                if payload.len() < size_of::<InetDiagMsg>() {
                    continue;
                }
                // SAFETY: 上方已校验 `payload.len() >= size_of::<InetDiagMsg>()`，采用非对齐读取。
                let diag =
                    unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<InetDiagMsg>()) };
                if let Some(entry) = decode_diag_msg(&diag) {
                    entries.push(entry);
                }
            }
            _ => {}
        }
    }

    Ok(ParsedNetlinkBatch {
        entries,
        done,
        ack,
        enoent,
    })
}

fn decode_diag_msg(msg: &InetDiagMsg) -> Option<DiagSocketEntry> {
    let local_port = u16::from_be_bytes(msg.id.idiag_sport);
    let remote_port = u16::from_be_bytes(msg.id.idiag_dport);
    let (local_ip, remote_ip) = match msg.idiag_family {
        LINUX_AF_INET => (
            IpAddr::V4(Ipv4Addr::from([
                msg.id.idiag_src[0],
                msg.id.idiag_src[1],
                msg.id.idiag_src[2],
                msg.id.idiag_src[3],
            ])),
            IpAddr::V4(Ipv4Addr::from([
                msg.id.idiag_dst[0],
                msg.id.idiag_dst[1],
                msg.id.idiag_dst[2],
                msg.id.idiag_dst[3],
            ])),
        ),
        LINUX_AF_INET6 => (
            IpAddr::V6(Ipv6Addr::from(msg.id.idiag_src)),
            IpAddr::V6(Ipv6Addr::from(msg.id.idiag_dst)),
        ),
        _ => return None,
    };

    Some(DiagSocketEntry {
        local: SocketAddr::new(local_ip, local_port),
        remote: SocketAddr::new(remote_ip, remote_port),
        uid: msg.idiag_uid,
        inode: msg.idiag_inode,
    })
}

#[cfg(target_os = "linux")]
fn find_pids_for_inodes(
    remaining_inodes: &mut HashSet<u32>,
    target_uids: &HashSet<u32>,
) -> HashMap<u32, u32> {
    let mut inode_to_pid = HashMap::new();
    let mut fallback_pids = Vec::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return inode_to_pid;
    };

    for entry in proc_entries.flatten() {
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = file_name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if target_uids.contains(&metadata.uid()) {
            scan_pid_fds(pid, remaining_inodes, &mut inode_to_pid);
            if remaining_inodes.is_empty() {
                return inode_to_pid;
            }
        } else {
            fallback_pids.push(pid);
        }
    }

    for pid in fallback_pids {
        if remaining_inodes.is_empty() {
            break;
        }
        scan_pid_fds(pid, remaining_inodes, &mut inode_to_pid);
    }

    inode_to_pid
}

#[cfg(target_os = "linux")]
fn scan_pid_fds(
    pid: u32,
    remaining_inodes: &mut HashSet<u32>,
    inode_to_pid: &mut HashMap<u32, u32>,
) {
    let Ok(fd_entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return;
    };
    for fd_entry in fd_entries.flatten() {
        let Ok(link) = fs::read_link(fd_entry.path()) else {
            continue;
        };
        let Some(link_str) = link.to_str() else {
            continue;
        };
        let Some(inode) = parse_socket_inode(link_str) else {
            continue;
        };
        if remaining_inodes.remove(&inode) {
            inode_to_pid.insert(inode, pid);
            if remaining_inodes.is_empty() {
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if let Ok(exe_path) = fs::read_link(format!("/proc/{pid}/exe"))
        && let Some(raw_path) = exe_path.to_str()
        && let Some((name, cleaned_path)) = clean_linux_exe_path(raw_path)
    {
        return Some(ProcessIdentity {
            pid,
            name,
            path: Some(cleaned_path),
        });
    }

    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let name = clean_linux_comm(&comm)?;
    Some(ProcessIdentity {
        pid,
        name,
        path: None,
    })
}

pub(crate) fn parse_socket_inode(link_target: &str) -> Option<u32> {
    link_target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u32>()
        .ok()
        .filter(|&inode| inode != 0)
}

pub(crate) fn clean_linux_exe_path(raw_path: &str) -> Option<(String, String)> {
    let cleaned = raw_path.strip_suffix(" (deleted)").unwrap_or(raw_path);
    let name = extract_file_name(cleaned)?;
    Some((name, cleaned.to_owned()))
}

pub(crate) fn clean_linux_comm(raw_comm: &str) -> Option<String> {
    let trimmed = raw_comm.trim();
    is_valid_name(trimmed).then(|| trimmed.to_owned())
}
