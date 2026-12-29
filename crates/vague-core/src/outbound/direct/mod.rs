use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};
use vague_rule::OutboundPriority;

use crate::dns::FakeIpManager;
use crate::routing::{ActiveRouteTable, DomainResolver, IpFamily, IpRuntimeState, RouteTable};
use crate::ss::tcp::TCP_PREPARATION_BUDGET;

use super::OutboundTarget;

mod tcp_dial;
mod udp;

#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use tcp_dial::{HAPPY_EYEBALLS_DELAY, cancelled_error, connect_nonblocking_socket, dial_candidate_addrs_with};
#[cfg(not(test))]
use tcp_dial::cancelled_error;
pub(crate) use tcp_dial::connect_nonblocking_socket_detailed;
use tcp_dial::dial_candidate_addrs;
pub use udp::DirectUdpSocket;
use udp::bind_udp_socket;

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
    fake_ips: Arc<FakeIpManager>,
    ip_runtime: Arc<IpRuntimeState>,
}

impl DirectOutbound {
    /// 使用指定直连模式与必需的内部域名解析器创建直连出站。
    pub fn new(mode: DirectMode, resolver: Arc<dyn DomainResolver>) -> Self {
        Self {
            mode,
            resolver,
            fake_ips: Arc::new(FakeIpManager::default()),
            ip_runtime: Arc::new(IpRuntimeState::default()),
        }
    }

    /// 绑定共享 Fake-IP 管理器与 IPv6/出站优先级运行态。
    pub fn with_ip_context(
        mut self,
        fake_ips: Arc<FakeIpManager>,
        ip_runtime: Arc<IpRuntimeState>,
    ) -> Self {
        self.fake_ips = fake_ips;
        self.ip_runtime = ip_runtime;
        self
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

    /// 解析直连目标为可直连的真实 `SocketAddr` 列表；域名目标忽略 `family_hint`，按 IPv6 出站能力与出站优先级排序。
    pub async fn resolve_target_addrs(
        &self,
        target: &OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
    ) -> io::Result<Vec<SocketAddr>> {
        let (first, rest) = resolve_target_addrs(
            &*self.resolver,
            &self.fake_ips,
            &self.ip_runtime,
            target,
            resolved_ips,
            family_hint,
        )
        .await?;
        let mut addrs = Vec::with_capacity(1 + rest.len());
        addrs.push(first);
        addrs.extend(rest);
        Ok(addrs)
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
        self.connect_tcp_detailed_with_deadline(
            target,
            resolved_ips,
            family_hint,
            deadline,
            connect_timeout,
            cancel,
        )
        .await
        .map(|(stream, _)| stream)
    }

    /// 建立直连 TCP 流，同时返回 DNS 解析完成后实际用于拨号的截止时间。
    pub(crate) async fn connect_tcp_detailed_with_deadline(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        connect_timeout: Option<Duration>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(TcpStream, Instant), DirectConnectError> {
        let addrs = self
            .resolve_addrs_detailed(&target, resolved_ips, family_hint, deadline, cancel)
            .await?;
        let dial_deadline =
            connect_timeout.map_or(deadline, |timeout| deadline.min(Instant::now() + timeout));
        let stream = dial_candidate_addrs(&self.mode, addrs, dial_deadline, cancel).await?;
        Ok((stream, dial_deadline))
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
        DirectUdpSocket::new(
            self.mode.clone(),
            Arc::clone(&self.resolver),
            Arc::clone(&self.fake_ips),
            Arc::clone(&self.ip_runtime),
            None,
        )
    }

    /// 按指定目标地址族预绑定本地直连 UDP 套接字。
    pub fn bind_udp(&self, destination: SocketAddr) -> io::Result<DirectUdpSocket> {
        let socket = bind_udp_socket(&self.mode, destination)?;
        Ok(DirectUdpSocket::new(
            self.mode.clone(),
            Arc::clone(&self.resolver),
            Arc::clone(&self.fake_ips),
            Arc::clone(&self.ip_runtime),
            Some(Arc::new(socket)),
        ))
    }
}

fn non_empty_addrs(addrs: Vec<SocketAddr>, message: &str) -> io::Result<(SocketAddr, Vec<SocketAddr>)> {
    let mut iter = addrs.into_iter();
    let Some(first) = iter.next() else {
        return Err(io::Error::new(io::ErrorKind::NotFound, message.to_owned()));
    };
    Ok((first, iter.collect()))
}

pub(super) async fn resolve_target_addrs(
    resolver: &dyn DomainResolver,
    fake_ips: &FakeIpManager,
    ip_runtime: &IpRuntimeState,
    target: &OutboundTarget,
    resolved_ips: &[IpAddr],
    _family_hint: Option<IpFamily>,
) -> io::Result<(SocketAddr, Vec<SocketAddr>)> {
    match target {
        OutboundTarget::Ip(address) => {
            if fake_ips.contains(address.ip()) {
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
            Ok((*address, Vec::new()))
        }
        OutboundTarget::Domain { host, port } => {
            if host.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "直连出站域名目标为空",
                ));
            }
            let ipv6_outbound = ip_runtime.ipv6_outbound_available();
            let priority = ip_runtime.outbound_priority();
            let pre_resolved = filter_real_ips(
                resolved_ips.iter().copied(),
                fake_ips,
                ipv6_outbound,
                priority,
            );
            if !pre_resolved.is_empty() {
                let addrs = pre_resolved
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect();
                return non_empty_addrs(addrs, "直连出站缺少可用目标地址");
            }

            // 域名目标不透传入站地址族提示，避免 Fake-IPv6/v4 锁死单族查询并违背 IPv6 能力与优先级策略。
            let resolved = resolver.resolve(host, None).await.map_err(|error| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("直连出站域名解析失败：{error}"),
                )
            })?;
            let filtered = filter_real_ips(resolved, fake_ips, ipv6_outbound, priority);
            let addrs = filtered
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect();
            non_empty_addrs(addrs, &format!("直连出站域名 {host} 无可用真实 IP 记录"))
        }
    }
}

fn filter_real_ips(
    ips: impl IntoIterator<Item = IpAddr>,
    fake_ips: &FakeIpManager,
    ipv6_outbound_available: bool,
    priority: OutboundPriority,
) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        if fake_ips.contains(ip) {
            continue;
        }
        if !ipv6_outbound_available && ip.is_ipv6() {
            continue;
        }
        if ip.is_ipv4() {
            if !v4.contains(&ip) {
                v4.push(ip);
            }
        } else if !v6.contains(&ip) {
            v6.push(ip);
        }
    }
    match priority {
        OutboundPriority::PreferIpv4 => {
            v4.extend(v6);
            v4
        }
        OutboundPriority::PreferIpv6 => {
            v6.extend(v4);
            v6
        }
    }
}

#[cfg(test)]
#[path = "../direct_test.rs"]
mod tests;
