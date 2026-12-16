use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use crate::routing::resolver::in_fake_ip_pool;
use crate::routing::{ActiveRouteTable, DomainResolver, IpFamily, RouteTable};
use crate::ss::tcp::TCP_PREPARATION_BUDGET;

use super::{OutboundDatagram, OutboundTarget};

const UDP_RECV_BUFFER_BYTES: usize = 65_536;

/// 直连 TCP 建连细粒度错误分类，用于精确区分 DNS/本地参数/取消与远端拨号失败。
#[derive(Debug)]
pub enum DirectConnectError {
    DnsFailed(io::Error),
    InvalidOrLocal(io::Error),
    Cancelled(io::Error),
    ConnectFailed(io::Error),
    ConnectTimeout(io::Error),
}

impl DirectConnectError {
    /// 转换为通用 IO 错误以保持外层错误接口兼容。
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::DnsFailed(err)
            | Self::InvalidOrLocal(err)
            | Self::Cancelled(err)
            | Self::ConnectFailed(err)
            | Self::ConnectTimeout(err) => err,
        }
    }
}

impl fmt::Display for DirectConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsFailed(err)
            | Self::InvalidOrLocal(err)
            | Self::Cancelled(err)
            | Self::ConnectFailed(err)
            | Self::ConnectTimeout(err) => write!(formatter, "{err}"),
        }
    }
}

impl std::error::Error for DirectConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DnsFailed(err)
            | Self::InvalidOrLocal(err)
            | Self::Cancelled(err)
            | Self::ConnectFailed(err)
            | Self::ConnectTimeout(err) => Some(err),
        }
    }
}

/// 直连出站模式：系统网络直连、绑定固定原始路由表或跟随动态原始路由表无锁切换。
#[derive(Clone)]
pub enum DirectMode {
    System,
    BoundInterface(Arc<RouteTable>),
    Dynamic(ActiveRouteTable),
}

/// 直连出站实现；域名目标严禁回退系统 DNS，必须消费路由解析结果或内部 `DomainResolver`。
#[derive(Clone)]
pub struct DirectOutbound {
    mode: DirectMode,
    resolver: Arc<dyn DomainResolver>,
}

impl DirectOutbound {
    /// 使用指定直连模式与必需的内部域名解析器创建直连出站。
    pub fn new(mode: DirectMode, resolver: Arc<dyn DomainResolver>) -> Self {
        Self { mode, resolver }
    }

    /// 创建系统网络直连出站（适用于 HTTP 代理等无需绑定物理出接口的场景）。
    pub fn system(resolver: Arc<dyn DomainResolver>) -> Self {
        Self::new(DirectMode::System, resolver)
    }

    /// 创建绑定原始物理出接口的直连出站（适用于 TUN 防环回直连）。
    pub fn bound_interface(
        route_table: Arc<RouteTable>,
        resolver: Arc<dyn DomainResolver>,
    ) -> Self {
        Self::new(DirectMode::BoundInterface(route_table), resolver)
    }

    /// 创建随 `ActiveRouteTable` 动态切换物理出接口绑定与系统直连的直连出站。
    pub fn dynamic(active_routes: ActiveRouteTable, resolver: Arc<dyn DomainResolver>) -> Self {
        Self::new(DirectMode::Dynamic(active_routes), resolver)
    }

    pub fn mode(&self) -> &DirectMode {
        &self.mode
    }

    /// 解析直连目标为可直连的真实 `SocketAddr` 列表，过滤 Fake-IP 地址池并遵循地址族提示。
    pub async fn resolve_target_addrs(
        &self,
        target: &OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
    ) -> io::Result<Vec<SocketAddr>> {
        match target {
            OutboundTarget::Ip(address) => {
                if in_fake_ip_pool(address.ip()) {
                    crate::log::error(format_args!(
                        "直连出站拒绝连接 Fake-IP 地址池目标 flow_id={} ip={}",
                        crate::flow_log::flow_id_label(None),
                        address.ip(),
                    ));
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "直连出站拒绝连接 Fake-IP 地址池目标",
                    ));
                }
                Ok(vec![*address])
            }
            OutboundTarget::Domain { host, port } => {
                if host.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "直连出站域名目标为空",
                    ));
                }
                let pre_resolved = filter_real_ips(resolved_ips.iter().copied(), family_hint);
                if !pre_resolved.is_empty() {
                    return Ok(pre_resolved
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, *port))
                        .collect());
                }

                let resolved = self
                    .resolver
                    .resolve(host, family_hint)
                    .await
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("直连出站域名解析失败：{error}"),
                        )
                    })?;
                let filtered = filter_real_ips(resolved, family_hint);
                if filtered.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("直连出站域名 {host} 无可用真实 IP 记录"),
                    ));
                }
                Ok(filtered
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect())
            }
        }
    }

    /// 使用默认准备超时建立直连 TCP 流。
    pub async fn connect_tcp(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
    ) -> io::Result<TcpStream> {
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        self.connect_tcp_with_deadline_and_cancel(
            target,
            resolved_ips,
            family_hint,
            Instant::now() + TCP_PREPARATION_BUDGET,
            &mut cancel_rx,
        )
        .await
    }

    /// 在截止时间与外部取消控制下建立直连 TCP 流。
    pub async fn connect_tcp_with_deadline_and_cancel(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> io::Result<TcpStream> {
        self.connect_tcp_detailed(target, resolved_ips, family_hint, deadline, None, cancel)
            .await
            .map_err(DirectConnectError::into_io_error)
    }

    /// 在截止时间、可选拨号超时与取消信号控制下建立直连 TCP 流，并返回细粒度错误分类。
    pub async fn connect_tcp_detailed(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        connect_timeout: Option<Duration>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<TcpStream, DirectConnectError> {
        let addrs = self
            .resolve_addrs_detailed(&target, resolved_ips, family_hint, deadline, cancel)
            .await?;
        let dial_deadline =
            connect_timeout.map_or(deadline, |timeout| deadline.min(Instant::now() + timeout));
        dial_candidate_addrs(&self.mode, addrs, dial_deadline, cancel).await
    }

    async fn resolve_addrs_detailed(
        &self,
        target: &OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Vec<SocketAddr>, DirectConnectError> {
        if *cancel.borrow() {
            return Err(DirectConnectError::Cancelled(cancelled_error()));
        }
        let resolve = timeout_at(
            deadline,
            self.resolve_target_addrs(target, resolved_ips, family_hint),
        );
        tokio::pin!(resolve);
        tokio::select! {
            biased;
            _ = cancel.changed() => Err(DirectConnectError::Cancelled(cancelled_error())),
            result = &mut resolve => match result {
                Ok(Ok(addrs)) => Ok(addrs),
                Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidInput => {
                    Err(DirectConnectError::InvalidOrLocal(error))
                }
                Ok(Err(error)) => Err(DirectConnectError::DnsFailed(error)),
                Err(_) => Err(DirectConnectError::DnsFailed(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "直连目标域名解析超时",
                ))),
            },
        }
    }

    /// 打开延迟绑定的直连 UDP 会话（首次发送时按解析到的目标地址族绑定本地套接字）。
    pub fn open_udp(&self) -> DirectUdpSocket {
        DirectUdpSocket::new(self.mode.clone(), Arc::clone(&self.resolver), None)
    }

    /// 按指定目标地址族预绑定本地直连 UDP 套接字。
    pub fn bind_udp(&self, destination: SocketAddr) -> io::Result<DirectUdpSocket> {
        let socket = bind_udp_socket(&self.mode, destination)?;
        Ok(DirectUdpSocket::new(
            self.mode.clone(),
            Arc::clone(&self.resolver),
            Some(Arc::new(socket)),
        ))
    }
}

/// 直连 UDP 会话，支持绑定物理出接口防环回与延迟按地址族绑定。
pub struct DirectUdpSocket {
    mode: DirectMode,
    resolver: Arc<dyn DomainResolver>,
    socket: Mutex<Option<Arc<UdpSocket>>>,
    closed: AtomicBool,
}

impl DirectUdpSocket {
    fn new(
        mode: DirectMode,
        resolver: Arc<dyn DomainResolver>,
        socket: Option<Arc<UdpSocket>>,
    ) -> Self {
        Self {
            mode,
            resolver,
            socket: Mutex::new(socket),
            closed: AtomicBool::new(false),
        }
    }

    fn ensure_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "直连 UDP 会话已关闭",
            ));
        }
        Ok(())
    }

    fn get_or_bind_socket(&self, destination: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        self.ensure_open()?;
        {
            let guard = self
                .socket
                .lock()
                .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?;
            if let Some(existing) = guard.as_ref() {
                let local = existing.local_addr()?;
                if local.is_ipv4() != destination.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "直连 UDP 目标地址族与已绑定套接字不一致",
                    ));
                }
                return Ok(Arc::clone(existing));
            }
        }

        let bound = Arc::new(bind_udp_socket(&self.mode, destination)?);
        let mut guard = self
            .socket
            .lock()
            .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?;
        self.ensure_open()?;
        if let Some(existing) = guard.as_ref() {
            let local = existing.local_addr()?;
            if local.is_ipv4() != destination.is_ipv4() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "直连 UDP 目标地址族与已绑定套接字不一致",
                ));
            }
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&bound));
        Ok(bound)
    }

    fn current_socket(&self) -> io::Result<Arc<UdpSocket>> {
        self.ensure_open()?;
        self.socket
            .lock()
            .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?
            .as_ref()
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "直连 UDP 套接字尚未绑定"))
    }

    /// 解析目标（消费 `resolved_ips` 或内部 `DomainResolver`）并发送单个 UDP 数据报。
    pub async fn send(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        payload: &[u8],
    ) -> io::Result<usize> {
        self.ensure_open()?;
        let direct = DirectOutbound::new(self.mode.clone(), Arc::clone(&self.resolver));
        let addrs = direct
            .resolve_target_addrs(&target, resolved_ips, family_hint)
            .await?;
        let destination = addrs[0];
        let socket = self.get_or_bind_socket(destination)?;
        let sent = socket.send_to(payload, destination).await?;
        if sent != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "直连 UDP 数据报发送长度不完整",
            ));
        }
        Ok(sent)
    }

    /// 等待并接收一条 UDP 数据报。
    pub async fn recv(&self) -> io::Result<OutboundDatagram> {
        let socket = self.current_socket()?;
        let mut buffer = vec![0_u8; UDP_RECV_BUFFER_BYTES];
        #[cfg(windows)]
        let (length, source) = loop {
            match socket.recv_from(&mut buffer).await {
                Ok(received) => break received,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    // Windows 对未连接 UDP 套接字的 ICMP 端口不可达返回 ConnectionReset，忽略并继续接收，避免误断共享物理关联。
                    self.ensure_open()?;
                    continue;
                }
                Err(error) => return Err(error),
            }
        };
        #[cfg(not(windows))]
        let (length, source) = socket.recv_from(&mut buffer).await?;
        self.ensure_open()?;
        Ok(OutboundDatagram {
            source: OutboundTarget::Ip(source),
            payload: Bytes::copy_from_slice(&buffer[..length]),
        })
    }

    /// 返回当前已绑定的本地套接字地址。
    pub fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.ensure_open()?;
        let guard = self
            .socket
            .lock()
            .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?;
        match guard.as_ref() {
            Some(socket) => socket.local_addr().map(Some),
            None => Ok(None),
        }
    }

    /// 关闭直连 UDP 会话并释放底层套接字。
    pub async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.socket
            .lock()
            .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?
            .take();
        Ok(())
    }
}

fn filter_real_ips(
    ips: impl IntoIterator<Item = IpAddr>,
    family_hint: Option<IpFamily>,
) -> Vec<IpAddr> {
    let mut filtered = Vec::new();
    for ip in ips {
        if in_fake_ip_pool(ip) {
            continue;
        }
        let family_ok = match family_hint {
            Some(IpFamily::V4) => ip.is_ipv4(),
            Some(IpFamily::V6) => ip.is_ipv6(),
            None => true,
        };
        if family_ok && !filtered.contains(&ip) {
            filtered.push(ip);
        }
    }
    filtered
}

fn unspecified_zero_port(is_ipv4: bool) -> SocketAddr {
    if is_ipv4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

fn bind_udp_socket(mode: &DirectMode, destination: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr = unspecified_zero_port(destination.is_ipv4());
    let bound_table = match mode {
        DirectMode::BoundInterface(route_table) => Some(Arc::clone(route_table)),
        DirectMode::Dynamic(active_routes) => active_routes.load(),
        DirectMode::System => None,
    };
    let socket = match bound_table {
        Some(route_table) => {
            let socket = route_table.create_udp_socket(destination)?;
            // 仅绑定接口选项不会分配本地端口，必须显式 bind 零端口以确保 Windows 可 recv_from。
            socket.bind(&socket2::SockAddr::from(bind_addr))?;
            socket
        }
        None => {
            let domain = if destination.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            let socket =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            socket.bind(&socket2::SockAddr::from(bind_addr))?;
            socket
        }
    };
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

async fn dial_candidate_addrs(
    mode: &DirectMode,
    addrs: Vec<SocketAddr>,
    dial_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    let mut last_error: Option<DirectConnectError> = None;
    for addr in addrs {
        if *cancel.borrow() {
            return Err(DirectConnectError::Cancelled(cancelled_error()));
        }
        match connect_tcp_addr_detailed(mode, addr, dial_deadline, cancel).await {
            Ok(stream) => return Ok(stream),
            Err(
                err @ (DirectConnectError::Cancelled(_) | DirectConnectError::ConnectTimeout(_)),
            ) => {
                return Err(err);
            }
            Err(err @ DirectConnectError::ConnectFailed(_)) => {
                last_error = Some(err);
            }
            Err(err @ DirectConnectError::InvalidOrLocal(_)) => {
                if !matches!(last_error, Some(DirectConnectError::ConnectFailed(_))) {
                    last_error = Some(err);
                }
            }
            Err(err @ DirectConnectError::DnsFailed(_)) => {
                if last_error.is_none() {
                    last_error = Some(err);
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        DirectConnectError::DnsFailed(io::Error::new(
            io::ErrorKind::NotFound,
            "直连出站缺少可用目标地址",
        ))
    }))
}

async fn connect_tcp_addr_detailed(
    mode: &DirectMode,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    let socket = create_tcp_socket_for_mode(mode, destination)?;
    connect_nonblocking_socket_detailed(socket, destination, deadline, cancel).await
}

fn create_tcp_socket_for_mode(
    mode: &DirectMode,
    destination: SocketAddr,
) -> Result<socket2::Socket, DirectConnectError> {
    let bound_table = match mode {
        DirectMode::System => None,
        DirectMode::BoundInterface(route_table) => Some(Arc::clone(route_table)),
        DirectMode::Dynamic(active_routes) => active_routes.load(),
    };
    match bound_table {
        None => {
            let domain = if destination.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(DirectConnectError::InvalidOrLocal)
        }
        Some(route_table) => route_table
            .create_tcp_socket(destination)
            .map_err(DirectConnectError::InvalidOrLocal),
    }
}

#[cfg(test)]
pub(crate) async fn connect_nonblocking_socket(
    socket: socket2::Socket,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<TcpStream> {
    connect_nonblocking_socket_detailed(socket, destination, deadline, cancel)
        .await
        .map_err(DirectConnectError::into_io_error)
}

async fn connect_nonblocking_socket_detailed(
    socket: socket2::Socket,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    if *cancel.borrow() {
        return Err(DirectConnectError::Cancelled(cancelled_error()));
    }
    socket
        .set_nonblocking(true)
        .map_err(DirectConnectError::InvalidOrLocal)?;
    match socket.connect(&socket2::SockAddr::from(destination)) {
        Ok(()) => {}
        Err(error) if connect_is_pending(&error) => {}
        Err(error) => return Err(DirectConnectError::ConnectFailed(error)),
    }

    let std_stream: std::net::TcpStream = socket.into();
    std_stream
        .set_nonblocking(true)
        .map_err(DirectConnectError::InvalidOrLocal)?;
    let stream = TcpStream::from_std(std_stream).map_err(DirectConnectError::InvalidOrLocal)?;
    wait_socket_connected(&stream, deadline, cancel).await?;
    Ok(stream)
}

async fn wait_socket_connected(
    stream: &TcpStream,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), DirectConnectError> {
    let connected = async {
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        stream.peer_addr().map(|_| ())
    };
    let wait = timeout_at(deadline, connected);
    tokio::pin!(wait);
    tokio::select! {
        biased;
        _ = cancel.changed() => Err(DirectConnectError::Cancelled(cancelled_error())),
        result = &mut wait => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DirectConnectError::ConnectFailed(error)),
            Err(_) => Err(DirectConnectError::ConnectTimeout(io::Error::new(
                io::ErrorKind::TimedOut,
                "直连 TCP 连接超时",
            ))),
        },
    }
}

fn connect_is_pending(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(unix)]
    if error
        .raw_os_error()
        .is_some_and(|code| code == libc::EINPROGRESS || code == libc::EALREADY)
    {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10035..=10037)) {
        return true;
    }
    false
}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "直连出站连接已取消")
}

#[cfg(test)]
#[path = "direct_test.rs"]
mod tests;
