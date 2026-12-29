use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, GetLastError, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE,
    MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_BASIC, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::{BatchMatcher, LocalUdpEndpoints, ProcessIdentity, SocketQuery, extract_file_name};

const MAX_TABLE_QUERY_ATTEMPTS: usize = 16;
const INITIAL_IMAGE_NAME_UTF16_LEN: usize = 1024;
const MAX_IMAGE_NAME_UTF16_LEN: usize = 32768;

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 为 `OpenProcess` 返回的非空拥有型句柄，仅在 `Drop` 中关闭一次。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// 枚举 Windows 当前全部活跃本地 UDP 绑定端点。
pub(super) fn list_local_udp_endpoints() -> io::Result<LocalUdpEndpoints> {
    let mut endpoints = Vec::new();

    if let Some(words) = query_udp_table(AF_INET as u32, UDP_TABLE_BASIC)? {
        for_each_table_row::<MIB_UDPTABLE, MIB_UDPROW>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                let ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
                let port = u16::from_be(row.dwLocalPort as u16);
                endpoints.push((IpAddr::V4(ip), port));
            },
        );
    }

    if let Some(words) = query_udp_table(AF_INET6 as u32, UDP_TABLE_BASIC)? {
        for_each_table_row::<MIB_UDP6TABLE, MIB_UDP6ROW>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                // SAFETY: `MIB_UDP6ROW.dwLocalAddr` 为 IPv6 地址字节联合体，`u.Byte` 覆盖其完整 16 字节布局。
                let ip = Ipv6Addr::from(unsafe { row.dwLocalAddr.u.Byte });
                let port = u16::from_be(row.dwLocalPort as u16);
                endpoints.push((IpAddr::V6(ip), port));
            },
        );
    }

    Ok(LocalUdpEndpoints::from_endpoints(endpoints))
}

/// 按本批查询实际涉及协议族调用 Windows 原生表并解析命中 PID 的完整进程路径。
pub(super) fn lookup_socket_processes(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    let mut matcher = BatchMatcher::<u32>::new(queries);

    if matcher.has_ipv4_tcp()
        && let Some(words) = query_tcp_table(AF_INET as u32)?
    {
        for_each_table_row::<MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                let local = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwLocalAddr))),
                    u16::from_be(row.dwLocalPort as u16),
                );
                let remote = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwRemoteAddr))),
                    u16::from_be(row.dwRemotePort as u16),
                );
                matcher.record_tcp(local, remote, row.dwOwningPid);
            },
        );
    }

    if (matcher.has_ipv6_tcp() || matcher.has_unmatched_ipv4_tcp())
        && let Some(words) = query_tcp_table(AF_INET6 as u32)?
    {
        for_each_table_row::<MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                let local = SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                    u16::from_be(row.dwLocalPort as u16),
                );
                let remote = SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                    u16::from_be(row.dwRemotePort as u16),
                );
                matcher.record_tcp(local, remote, row.dwOwningPid);
            },
        );
    }

    if matcher.has_ipv4_udp()
        && let Some(words) = query_udp_table(AF_INET as u32, UDP_TABLE_OWNER_PID)?
    {
        for_each_table_row::<MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                let local = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(row.dwLocalAddr))),
                    u16::from_be(row.dwLocalPort as u16),
                );
                matcher.record_udp(local, row.dwOwningPid);
            },
        );
    }

    if (matcher.has_ipv6_udp() || matcher.has_unmatched_ipv4_udp_for_v6_fallback())
        && let Some(words) = query_udp_table(AF_INET6 as u32, UDP_TABLE_OWNER_PID)?
    {
        for_each_table_row::<MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID>(
            &words,
            |table| table.dwNumEntries,
            |row| {
                let local = SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                    u16::from_be(row.dwLocalPort as u16),
                );
                matcher.record_udp(local, row.dwOwningPid);
            },
        );
    }

    let matched_pids = matcher.finish();
    let mut resolved: HashMap<u32, Option<ProcessIdentity>> = HashMap::new();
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

pub(crate) fn resolve_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if pid == 0 {
        return None;
    }
    if pid == 4 {
        return Some(ProcessIdentity {
            pid: 4,
            name: "System".to_owned(),
            path: None,
        });
    }

    // SAFETY: 仅请求 `PROCESS_QUERY_LIMITED_INFORMATION` 权限，返回句柄由 `HandleGuard` 负责释放。
    let handle = HandleGuard(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if handle.0.is_null() {
        return None;
    }

    let mut capacity = INITIAL_IMAGE_NAME_UTF16_LEN;
    let mut buffer = vec![0u16; capacity];
    loop {
        let mut len = buffer.len() as u32;
        // SAFETY: `handle.0` 有效，`buffer` 为可写 UTF-16 缓冲区，`len` 初始为缓冲区长度。
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                0 as PROCESS_NAME_FORMAT,
                buffer.as_mut_ptr(),
                &mut len,
            )
        };
        if ok != 0 {
            if len == 0 {
                return None;
            }
            let full_path = String::from_utf16(buffer.get(..len as usize)?).ok()?;
            let name = extract_file_name(&full_path)?;
            return Some(ProcessIdentity {
                pid,
                name,
                path: Some(full_path),
            });
        }
        // SAFETY: 紧随 `QueryFullProcessImageNameW` 失败后立即读取当前线程 Win32 错误码。
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && capacity < MAX_IMAGE_NAME_UTF16_LEN {
            capacity = (capacity * 2).min(MAX_IMAGE_NAME_UTF16_LEN);
            buffer.resize(capacity, 0);
            continue;
        }
        return None;
    }
}

fn query_tcp_table(family: u32) -> io::Result<Option<Vec<u32>>> {
    query_extended_table(
        // SAFETY: `query_extended_table` 保证 `ptr` 为空或指向容量不小于 `*size` 字节的可写缓冲。
        |ptr, size| unsafe {
            GetExtendedTcpTable(ptr, size, 0, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        },
        "枚举 Windows TCP 表缓冲区重试超限",
    )
}

fn query_udp_table(family: u32, table_class: i32) -> io::Result<Option<Vec<u32>>> {
    query_extended_table(
        // SAFETY: `query_extended_table` 保证 `ptr` 为空或指向容量不小于 `*size` 字节的可写缓冲。
        |ptr, size| unsafe { GetExtendedUdpTable(ptr, size, 0, family, table_class, 0) },
        "枚举 Windows UDP 表缓冲区重试超限",
    )
}

fn query_extended_table(
    mut call: impl FnMut(*mut c_void, *mut u32) -> u32,
    overflow_msg: &str,
) -> io::Result<Option<Vec<u32>>> {
    let mut size: u32 = 0;
    let mut code = call(std::ptr::null_mut(), &mut size);
    let mut words = Vec::<u32>::new();
    let mut attempts = 0usize;
    while code == ERROR_INSUFFICIENT_BUFFER {
        words = vec![0u32; (size as usize).div_ceil(size_of::<u32>())];
        code = call(words.as_mut_ptr().cast::<c_void>(), &mut size);
        attempts += 1;
        if attempts > MAX_TABLE_QUERY_ATTEMPTS {
            return Err(io::Error::other(overflow_msg));
        }
    }
    if code == ERROR_NO_DATA {
        return Ok(None);
    }
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(Some(words))
}

fn for_each_table_row<Table, Row: Copy>(
    words: &[u32],
    num_entries: fn(&Table) -> u32,
    mut on_row: impl FnMut(Row),
) {
    let available_bytes = std::mem::size_of_val(words);
    if available_bytes < size_of::<Table>() {
        return;
    }
    let table_ptr = words.as_ptr().cast::<Table>();
    // SAFETY: `available_bytes >= size_of::<Table>()` 已校验，且 `words` 按 `u32` 对齐。
    let count = num_entries(unsafe { &*table_ptr }) as usize;
    let required_bytes = size_of::<u32>().saturating_add(count.saturating_mul(size_of::<Row>()));
    if required_bytes > available_bytes {
        return;
    }
    // SAFETY: Windows MIB 表结构头部为 `dwNumEntries(u32)`，紧随其后为连续 `Row` 数组，总字节数已校验。
    let rows_ptr = unsafe { words.as_ptr().add(1).cast::<Row>() };
    for idx in 0..count {
        // SAFETY: `idx < count` 且 `required_bytes <= available_bytes`，采用非对齐读取兼容任意 Row 对齐要求。
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(idx)) };
        on_row(row);
    }
}
