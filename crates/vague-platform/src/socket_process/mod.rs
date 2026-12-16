use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

#[cfg(any(target_os = "linux", test))]
pub(crate) mod linux;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod macos;
#[cfg(target_os = "windows")]
pub(crate) mod windows;

/// Socket 传输协议类型。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

/// 批量进程归属查询请求。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SocketQuery {
    pub protocol: SocketProtocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
}

impl SocketQuery {
    /// 构造 TCP 四元组查询请求。
    pub fn tcp(local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            protocol: SocketProtocol::Tcp,
            local,
            remote: Some(remote),
        }
    }

    /// 构造 UDP 本地端点查询请求。
    pub fn udp(local: SocketAddr) -> Self {
        Self {
            protocol: SocketProtocol::Udp,
            local,
            remote: None,
        }
    }
}

/// 平台原生查询返回的进程身份信息。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
}

/// 当前系统内所有活跃本地 UDP 绑定端点快照。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalUdpEndpoints {
    endpoints: HashSet<(IpAddr, u16)>,
}

impl LocalUdpEndpoints {
    /// 从端点迭代器构造快照，自动规范化 IPv4-mapped IPv6 地址。
    pub fn from_endpoints(endpoints: impl IntoIterator<Item = (IpAddr, u16)>) -> Self {
        let mut set = HashSet::new();
        for (ip, port) in endpoints {
            set.insert((canonicalize_ip(ip), port));
        }
        Self { endpoints: set }
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// 判断 `(local_ip, local_port)` 是否仍被本地 UDP socket 持有（支持 `0.0.0.0` 与双栈 `[::]` 通配）。
    pub fn contains(&self, local_ip: IpAddr, local_port: u16) -> bool {
        let canonical = canonicalize_ip(local_ip);
        if self.endpoints.contains(&(canonical, local_port)) {
            return true;
        }
        match canonical {
            IpAddr::V4(_) => {
                self.endpoints
                    .contains(&(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port))
                    || self
                        .endpoints
                        .contains(&(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port))
            }
            IpAddr::V6(_) => self
                .endpoints
                .contains(&(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port)),
        }
    }
}

/// 轻量枚举本机当前所有活跃 UDP 本地端点（不解析进程名，供空闲巡检使用）。
pub fn list_local_udp_endpoints() -> io::Result<LocalUdpEndpoints> {
    list_local_udp_endpoints_impl()
}

/// 按目标端点批量反查对应进程的 PID、名称与完整可执行路径。
pub fn lookup_socket_processes(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    lookup_socket_processes_impl(queries)
}

#[cfg(target_os = "windows")]
fn list_local_udp_endpoints_impl() -> io::Result<LocalUdpEndpoints> {
    windows::list_local_udp_endpoints()
}

#[cfg(target_os = "linux")]
fn list_local_udp_endpoints_impl() -> io::Result<LocalUdpEndpoints> {
    linux::list_local_udp_endpoints()
}

#[cfg(target_os = "macos")]
fn list_local_udp_endpoints_impl() -> io::Result<LocalUdpEndpoints> {
    macos::list_local_udp_endpoints()
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn list_local_udp_endpoints_impl() -> io::Result<LocalUdpEndpoints> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "当前平台不支持枚举本地 UDP 端点",
    ))
}

#[cfg(target_os = "windows")]
fn lookup_socket_processes_impl(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    windows::lookup_socket_processes(queries)
}

#[cfg(target_os = "linux")]
fn lookup_socket_processes_impl(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    linux::lookup_socket_processes(queries)
}

#[cfg(target_os = "macos")]
fn lookup_socket_processes_impl(
    queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    macos::lookup_socket_processes(queries)
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn lookup_socket_processes_impl(
    _queries: &[SocketQuery],
) -> io::Result<Vec<Option<ProcessIdentity>>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "当前平台不支持原生 socket 进程归属查询",
    ))
}

pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_canonical(),
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
pub(crate) fn is_valid_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && !trimmed.contains('\u{fffd}') && !trimmed.eq_ignore_ascii_case("Unknown")
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
pub(crate) fn extract_file_name(raw_path: &str) -> Option<String> {
    let file_name = Path::new(raw_path).file_name()?.to_str()?;
    is_valid_name(file_name).then(|| file_name.to_owned())
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MatchSlot<T> {
    Unmatched,
    UdpV6Wildcard(T),
    UdpV4Wildcard(T),
    Exact(T),
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
type TcpTuple = ((IpAddr, u16), (IpAddr, u16));

/// 跨平台共享的批量 socket 匹配索引，按 `Exact > UdpV4Wildcard > UdpV6Wildcard` 结算优先级。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
pub(crate) struct BatchMatcher<T: Copy> {
    slots: Vec<MatchSlot<T>>,
    tcp_exact: HashMap<TcpTuple, Vec<usize>>,
    udp_exact: HashMap<(IpAddr, u16), Vec<usize>>,
    udp_v4_non_wildcard_by_port: HashMap<u16, Vec<usize>>,
    udp_v6_non_wildcard_by_port: HashMap<u16, Vec<usize>>,
    #[cfg(any(target_os = "windows", test))]
    ipv4_tcp_slots: Vec<usize>,
    #[cfg(any(target_os = "windows", test))]
    has_ipv4_tcp: bool,
    #[cfg(any(target_os = "windows", test))]
    has_ipv6_tcp: bool,
    #[cfg(any(target_os = "windows", target_os = "linux", test))]
    has_ipv4_udp: bool,
    #[cfg(any(target_os = "windows", target_os = "linux", test))]
    has_ipv6_udp: bool,
    exact_remaining: usize,
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos", test))]
impl<T: Copy> BatchMatcher<T> {
    pub(crate) fn new(queries: &[SocketQuery]) -> Self {
        let mut tcp_exact: HashMap<TcpTuple, Vec<usize>> = HashMap::new();
        let mut udp_exact: HashMap<(IpAddr, u16), Vec<usize>> = HashMap::new();
        let mut udp_v4_non_wildcard_by_port: HashMap<u16, Vec<usize>> = HashMap::new();
        let mut udp_v6_non_wildcard_by_port: HashMap<u16, Vec<usize>> = HashMap::new();
        #[cfg(any(target_os = "windows", test))]
        let mut ipv4_tcp_slots = Vec::new();
        #[cfg(any(target_os = "windows", test))]
        let mut has_ipv4_tcp = false;
        #[cfg(any(target_os = "windows", test))]
        let mut has_ipv6_tcp = false;
        #[cfg(any(target_os = "windows", target_os = "linux", test))]
        let mut has_ipv4_udp = false;
        #[cfg(any(target_os = "windows", target_os = "linux", test))]
        let mut has_ipv6_udp = false;

        for (index, query) in queries.iter().enumerate() {
            let local_ip = canonicalize_ip(query.local.ip());
            let local_port = query.local.port();
            match query.protocol {
                SocketProtocol::Tcp => {
                    let Some(remote) = query.remote else {
                        continue;
                    };
                    let remote_ip = canonicalize_ip(remote.ip());
                    let remote_port = remote.port();
                    match (local_ip, remote_ip) {
                        (IpAddr::V4(_), IpAddr::V4(_)) => {
                            #[cfg(any(target_os = "windows", test))]
                            {
                                has_ipv4_tcp = true;
                                ipv4_tcp_slots.push(index);
                            }
                        }
                        (IpAddr::V6(_), IpAddr::V6(_)) => {
                            #[cfg(any(target_os = "windows", test))]
                            {
                                has_ipv6_tcp = true;
                            }
                        }
                        _ => continue,
                    }
                    tcp_exact
                        .entry(((local_ip, local_port), (remote_ip, remote_port)))
                        .or_default()
                        .push(index);
                }
                SocketProtocol::Udp => {
                    udp_exact
                        .entry((local_ip, local_port))
                        .or_default()
                        .push(index);
                    match local_ip {
                        IpAddr::V4(_) => {
                            #[cfg(any(target_os = "windows", target_os = "linux", test))]
                            {
                                has_ipv4_udp = true;
                            }
                            if !local_ip.is_unspecified() {
                                udp_v4_non_wildcard_by_port
                                    .entry(local_port)
                                    .or_default()
                                    .push(index);
                            }
                        }
                        IpAddr::V6(_) => {
                            #[cfg(any(target_os = "windows", target_os = "linux", test))]
                            {
                                has_ipv6_udp = true;
                            }
                            if !local_ip.is_unspecified() {
                                udp_v6_non_wildcard_by_port
                                    .entry(local_port)
                                    .or_default()
                                    .push(index);
                            }
                        }
                    }
                }
            }
        }

        Self {
            slots: vec![MatchSlot::Unmatched; queries.len()],
            tcp_exact,
            udp_exact,
            udp_v4_non_wildcard_by_port,
            udp_v6_non_wildcard_by_port,
            #[cfg(any(target_os = "windows", test))]
            ipv4_tcp_slots,
            #[cfg(any(target_os = "windows", test))]
            has_ipv4_tcp,
            #[cfg(any(target_os = "windows", test))]
            has_ipv6_tcp,
            #[cfg(any(target_os = "windows", target_os = "linux", test))]
            has_ipv4_udp,
            #[cfg(any(target_os = "windows", target_os = "linux", test))]
            has_ipv6_udp,
            exact_remaining: queries.len(),
        }
    }

    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn has_ipv4_tcp(&self) -> bool {
        self.has_ipv4_tcp
    }

    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn has_ipv6_tcp(&self) -> bool {
        self.has_ipv6_tcp
    }

    #[cfg(any(target_os = "windows", target_os = "linux", test))]
    pub(crate) fn has_ipv4_udp(&self) -> bool {
        self.has_ipv4_udp
    }

    #[cfg(any(target_os = "windows", target_os = "linux", test))]
    pub(crate) fn has_ipv6_udp(&self) -> bool {
        self.has_ipv6_udp
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn ipv4_tcp_tuples(&self) -> Vec<((Ipv4Addr, u16), (Ipv4Addr, u16))> {
        self.tcp_exact
            .keys()
            .filter_map(|((l_ip, l_port), (r_ip, r_port))| match (*l_ip, *r_ip) {
                (IpAddr::V4(l), IpAddr::V4(r)) => Some(((l, *l_port), (r, *r_port))),
                _ => None,
            })
            .collect()
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn ipv6_tcp_tuples(&self) -> Vec<((Ipv6Addr, u16), (Ipv6Addr, u16))> {
        self.tcp_exact
            .keys()
            .filter_map(|((l_ip, l_port), (r_ip, r_port))| match (*l_ip, *r_ip) {
                (IpAddr::V6(l), IpAddr::V6(r)) => Some(((l, *l_port), (r, *r_port))),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn record_tcp(&mut self, local: SocketAddr, remote: SocketAddr, value: T) {
        let local_ip = canonicalize_ip(local.ip());
        let remote_ip = canonicalize_ip(remote.ip());
        let Some(indices) = self
            .tcp_exact
            .get(&((local_ip, local.port()), (remote_ip, remote.port())))
        else {
            return;
        };
        for &index in indices {
            if !matches!(self.slots[index], MatchSlot::Exact(_)) {
                self.slots[index] = MatchSlot::Exact(value);
                self.exact_remaining -= 1;
            }
        }
    }

    pub(crate) fn record_udp(&mut self, local: SocketAddr, value: T) {
        let local_ip = canonicalize_ip(local.ip());
        let port = local.port();
        if let Some(indices) = self.udp_exact.get(&(local_ip, port)) {
            for &index in indices {
                if !matches!(self.slots[index], MatchSlot::Exact(_)) {
                    self.slots[index] = MatchSlot::Exact(value);
                    self.exact_remaining -= 1;
                }
            }
        }
        if local_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            if let Some(indices) = self.udp_v4_non_wildcard_by_port.get(&port) {
                for &index in indices {
                    if matches!(
                        self.slots[index],
                        MatchSlot::Unmatched | MatchSlot::UdpV6Wildcard(_)
                    ) {
                        self.slots[index] = MatchSlot::UdpV4Wildcard(value);
                    }
                }
            }
        } else if local_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            if let Some(indices) = self.udp_v4_non_wildcard_by_port.get(&port) {
                for &index in indices {
                    if matches!(self.slots[index], MatchSlot::Unmatched) {
                        self.slots[index] = MatchSlot::UdpV6Wildcard(value);
                    }
                }
            }
            if let Some(indices) = self.udp_v6_non_wildcard_by_port.get(&port) {
                for &index in indices {
                    if matches!(self.slots[index], MatchSlot::Unmatched) {
                        self.slots[index] = MatchSlot::UdpV6Wildcard(value);
                    }
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn all_exact_matched(&self) -> bool {
        self.exact_remaining == 0
    }

    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn has_unmatched_ipv4_tcp(&self) -> bool {
        self.ipv4_tcp_slots
            .iter()
            .any(|&index| !matches!(self.slots[index], MatchSlot::Exact(_)))
    }

    #[cfg(any(target_os = "windows", target_os = "linux", test))]
    pub(crate) fn has_unmatched_ipv4_udp_for_v6_fallback(&self) -> bool {
        self.udp_v4_non_wildcard_by_port
            .values()
            .flatten()
            .any(|&index| matches!(self.slots[index], MatchSlot::Unmatched))
    }

    pub(crate) fn finish(self) -> Vec<Option<T>> {
        self.slots
            .into_iter()
            .map(|slot| match slot {
                MatchSlot::Unmatched => None,
                MatchSlot::UdpV6Wildcard(v) | MatchSlot::UdpV4Wildcard(v) | MatchSlot::Exact(v) => {
                    Some(v)
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "../socket_process_test.rs"]
mod tests;
