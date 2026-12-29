use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

/// IPv4 CIDR 网段过滤器。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    /// 按主机地址和前缀长度构造规范化 IPv4 CIDR。
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let network = u32::from(addr) & mask;
        Some(Self { network, mask })
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        (u32::from(addr) & self.mask) == self.network
    }
}

/// 存量连接重置排除条件。
#[derive(Clone, Debug, Default)]
pub struct ConnectionResetFilter {
    excluded_pids: HashSet<u32>,
    excluded_executables: HashSet<String>,
    excluded_remote_ips: HashSet<Ipv4Addr>,
    excluded_ipv4_cidrs: Vec<Ipv4Cidr>,
    excluded_tun_ipv4_cidrs: Vec<Ipv4Cidr>,
}

impl ConnectionResetFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn exclude_pid(&mut self, pid: u32) {
        self.excluded_pids.insert(pid);
    }

    pub fn exclude_executable(&mut self, path: &Path) {
        if let Some(key) = normalize_executable_key(path) {
            self.excluded_executables.insert(key);
        }
    }

    pub fn exclude_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => {
                self.excluded_remote_ips.insert(v4);
            }
            IpAddr::V6(v6) => {
                if let IpAddr::V4(v4) = v6.to_canonical() {
                    self.excluded_remote_ips.insert(v4);
                }
            }
        }
    }

    pub fn exclude_ipv4_cidr(&mut self, addr: Ipv4Addr, prefix_len: u8) {
        if let Some(cidr) = Ipv4Cidr::new(addr, prefix_len) {
            self.excluded_ipv4_cidrs.push(cidr);
        }
    }

    pub fn exclude_tun_ipv4_cidr(&mut self, addr: Ipv4Addr, prefix_len: u8) {
        if let Some(cidr) = Ipv4Cidr::new(addr, prefix_len) {
            self.excluded_tun_ipv4_cidrs.push(cidr);
        }
    }

    #[cfg(target_os = "windows")]
    fn has_excluded_executables(&self) -> bool {
        !self.excluded_executables.is_empty()
    }

    fn matches_executable(&self, path: &Path) -> bool {
        normalize_executable_key(path).is_some_and(|key| self.excluded_executables.contains(&key))
    }
}

/// 存量连接重置执行汇总。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConnectionResetSummary {
    pub scanned: usize,
    pub reset: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// 判断指定 IPv4 TCP 连接是否应被重置；严格排除系统、进程及旁路网段。
pub fn should_reset_ipv4_tcp(
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    pid: u32,
    executable: Option<&Path>,
    filter: &ConnectionResetFilter,
) -> bool {
    if pid == 0 || pid == 4 || filter.excluded_pids.contains(&pid) {
        return false;
    }
    if local_ip.is_unspecified()
        || remote_ip.is_unspecified()
        || local_ip.is_loopback()
        || remote_ip.is_loopback()
        || local_ip.is_link_local()
        || remote_ip.is_link_local()
        || local_ip.is_multicast()
        || remote_ip.is_multicast()
        || remote_ip.is_broadcast()
    {
        return false;
    }
    if filter
        .excluded_tun_ipv4_cidrs
        .iter()
        .any(|cidr| cidr.contains(local_ip) || cidr.contains(remote_ip))
    {
        return false;
    }
    if filter.excluded_remote_ips.contains(&remote_ip)
        || filter
            .excluded_ipv4_cidrs
            .iter()
            .any(|cidr| cidr.contains(remote_ip))
    {
        return false;
    }
    if executable.is_some_and(|path| filter.matches_executable(path)) {
        return false;
    }
    true
}

/// 在 TUN 就绪后重置系统既有的外部 IPv4 TCP 连接，促使长连接快速重连并切入 TUN。
pub fn reset_existing_connections(
    filter: &ConnectionResetFilter,
) -> io::Result<ConnectionResetSummary> {
    reset_existing_connections_impl(filter)
}

/// 剥离规范化为正斜杠后的 Windows 扩展长度路径前缀（大小写不敏感匹配 `//?/UNC/` 与 `//?/`）。
pub fn strip_windows_verbatim_prefix(path: &str) -> String {
    if let (Some(prefix), Some(rest)) = (path.get(..8), path.get(8..))
        && prefix.eq_ignore_ascii_case("//?/UNC/")
    {
        return format!("//{rest}");
    }
    if let (Some(prefix), Some(rest)) = (path.get(..4), path.get(4..))
        && prefix.eq_ignore_ascii_case("//?/")
    {
        return rest.to_owned();
    }
    path.to_owned()
}

fn normalize_executable_key(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    #[cfg(windows)]
    {
        let normalized = strip_windows_verbatim_prefix(&trimmed.replace('\\', "/"));
        Some(normalized.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        Some(trimmed.to_owned())
    }
}

#[cfg(target_os = "windows")]
fn reset_existing_connections_impl(
    filter: &ConnectionResetFilter,
) -> io::Result<ConnectionResetSummary> {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCPROW_LH,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, SetTcpEntry, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    fn query_process_executable(pid: u32) -> Option<PathBuf> {
        // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION` 权限查询可执行文件路径。
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; 1024];
        let mut len = buffer.len() as u32;
        // SAFETY: `handle` 已确认非空，`buffer` 容量为 `len` 个可写 UTF-16 单元。
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                0 as PROCESS_NAME_FORMAT,
                buffer.as_mut_ptr(),
                &mut len,
            )
        };
        // SAFETY: `handle` 为上方 `OpenProcess` 返回的非空拥有型句柄，此处唯一释放。
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        let text = String::from_utf16_lossy(buffer.get(..len as usize)?);
        Some(PathBuf::from(text))
    }

    let mut size: u32 = 0;
    // SAFETY: 首次调用传入空缓冲区指针，仅查询所需的 TCP 表字节长度。
    let mut code = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    let mut words = Vec::<u32>::new();
    let mut attempts = 0;
    while code == ERROR_INSUFFICIENT_BUFFER {
        words = vec![0u32; (size as usize).div_ceil(size_of::<u32>())];
        // SAFETY: `words` 按 `u32` 对齐且字节容量不小于 `size`。
        code = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast::<c_void>(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        attempts += 1;
        if attempts > 16 {
            return Err(io::Error::other("枚举 Windows TCP 连接表缓冲区重试超限"));
        }
    }
    if code == ERROR_NO_DATA {
        return Ok(ConnectionResetSummary::default());
    }
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if words.len() * size_of::<u32>() < size_of::<MIB_TCPTABLE_OWNER_PID>() {
        return Ok(ConnectionResetSummary::default());
    }

    // SAFETY: 已校验 `words` 总字节数 >= `size_of::<MIB_TCPTABLE_OWNER_PID>()` 且按 `u32` 对齐。
    let table = unsafe { &*(words.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let available_bytes = words.len() * size_of::<u32>();
    let required_bytes =
        size_of::<u32>().saturating_add(count.saturating_mul(size_of::<MIB_TCPROW_OWNER_PID>()));
    if required_bytes > available_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows TCP 连接表长度越界",
        ));
    }

    let rows_ptr = table.table.as_ptr();
    let mut summary = ConnectionResetSummary::default();
    let mut pid_executables: HashMap<u32, Option<PathBuf>> = HashMap::new();

    for idx in 0..count {
        // SAFETY: `idx < count` 且 `required_bytes <= available_bytes`，采用非对齐读取避免潜在对齐问题。
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(idx)) };
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 {
            continue;
        }
        summary.scanned += 1;
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
        let pid = row.dwOwningPid;

        if !should_reset_ipv4_tcp(local_ip, remote_ip, pid, None, filter) {
            summary.skipped += 1;
            continue;
        }
        if filter.has_excluded_executables() {
            let executable = pid_executables
                .entry(pid)
                .or_insert_with(|| query_process_executable(pid));
            if executable
                .as_deref()
                .is_some_and(|path| filter.matches_executable(path))
            {
                summary.skipped += 1;
                continue;
            }
        }

        let mut tcp_row = MIB_TCPROW_LH::default();
        tcp_row.Anonymous.dwState = MIB_TCP_STATE_DELETE_TCB as u32;
        tcp_row.dwLocalAddr = row.dwLocalAddr;
        tcp_row.dwLocalPort = row.dwLocalPort;
        tcp_row.dwRemoteAddr = row.dwRemoteAddr;
        tcp_row.dwRemotePort = row.dwRemotePort;

        // SAFETY: `tcp_row` 为栈上完整初始化的 `MIB_TCPROW_LH` 结构体，仅删除目标 TCB。
        let status = unsafe { SetTcpEntry(&tcp_row) };
        if status == NO_ERROR {
            summary.reset += 1;
        } else {
            summary.failed += 1;
        }
    }

    Ok(summary)
}

#[cfg(not(target_os = "windows"))]
fn reset_existing_connections_impl(
    _filter: &ConnectionResetFilter,
) -> io::Result<ConnectionResetSummary> {
    Ok(ConnectionResetSummary::default())
}

#[cfg(test)]
#[path = "connection_reset_test.rs"]
mod tests;
