use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::net::UdpSocket;

use crate::dns::FakeIpManager;
use crate::routing::{DomainResolver, IpFamily, IpRuntimeState};

use super::super::{OutboundDatagram, OutboundTarget};
use super::{DirectMode, resolve_target_addrs};

const UDP_RECV_BUFFER_BYTES: usize = 65_536;

/// 直连 UDP 会话，支持绑定物理出接口防环回与延迟按地址族绑定。
pub struct DirectUdpSocket {
    mode: DirectMode,
    resolver: Arc<dyn DomainResolver>,
    fake_ips: Arc<FakeIpManager>,
    ip_runtime: Arc<IpRuntimeState>,
    socket: Mutex<Option<Arc<UdpSocket>>>,
    closed: AtomicBool,
}

impl DirectUdpSocket {
    pub(super) fn new(
        mode: DirectMode,
        resolver: Arc<dyn DomainResolver>,
        fake_ips: Arc<FakeIpManager>,
        ip_runtime: Arc<IpRuntimeState>,
        socket: Option<Arc<UdpSocket>>,
    ) -> Self {
        Self {
            mode,
            resolver,
            fake_ips,
            ip_runtime,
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
                ensure_same_family(existing, destination)?;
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
            ensure_same_family(existing, destination)?;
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
        let (destination, _) = resolve_target_addrs(
            &*self.resolver,
            &self.fake_ips,
            &self.ip_runtime,
            &target,
            resolved_ips,
            family_hint,
        )
        .await?;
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
                }
                Err(error) => return Err(error),
            }
        };
        #[cfg(not(windows))]
        let (length, source) = socket.recv_from(&mut buffer).await?;
        self.ensure_open()?;
        #[allow(
            clippy::indexing_slicing,
            reason = "tokio recv_from 保证 length <= buffer.len()"
        )]
        let payload_slice = &buffer[..length];
        Ok(OutboundDatagram {
            source: OutboundTarget::Ip(source),
            payload: Bytes::copy_from_slice(payload_slice),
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
    pub fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.socket
            .lock()
            .map_err(|_| io::Error::other("直连 UDP 套接字锁已中毒"))?
            .take();
        Ok(())
    }
}

fn ensure_same_family(socket: &UdpSocket, destination: SocketAddr) -> io::Result<()> {
    let local = socket.local_addr()?;
    if local.is_ipv4() != destination.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "直连 UDP 目标地址族与已绑定套接字不一致",
        ));
    }
    Ok(())
}

fn unspecified_zero_port(is_ipv4: bool) -> SocketAddr {
    if is_ipv4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

pub(super) fn bind_udp_socket(mode: &DirectMode, destination: SocketAddr) -> io::Result<UdpSocket> {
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
