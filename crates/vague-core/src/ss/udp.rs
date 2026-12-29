use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::{ProxySocketError, UdpSocketType};
use shadowsocks::relay::udprelay::{DatagramReceive, DatagramSend, DatagramSocket, ProxySocket};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::{Instant, sleep_until};

use super::replay::ServerReplay;
use super::{ManagedSession, SsProxyClient, Target, client_context};

const UDP_SCRATCH_BYTES: usize = 65_536;
const UDP_SEND_BUFFER_BYTES: usize = 65_536;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

fn bind_udp_socket(endpoint: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if endpoint.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    ensure_min_udp_send_buffer(socket2::SockRef::from(&socket));
    socket.bind(&socket2::SockAddr::from(SocketAddr::new(endpoint.ip(), 0)))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn ensure_min_udp_send_buffer(socket: socket2::SockRef<'_>) {
    let current = match socket.send_buffer_size() {
        Ok(size) => size,
        Err(error) => {
            crate::log::warning(format_args!("读取 UDP 发送缓冲区大小失败：{error}"));
            return;
        }
    };
    if current < UDP_SEND_BUFFER_BYTES
        && let Err(error) = socket.set_send_buffer_size(UDP_SEND_BUFFER_BYTES)
    {
        crate::log::warning(format_args!(
            "设置 UDP 发送缓冲区至 {UDP_SEND_BUFFER_BYTES} 失败（当前 {current}）：{error}"
        ));
    }
}

/// SS代理返回的数据报来源及载荷。
pub struct ReceivedDatagram {
    pub source: Target,
    pub payload: Bytes,
}

struct PhysicalDatagramSocket(Arc<UdpSocket>);

impl DatagramSocket for PhysicalDatagramSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl DatagramReceive for PhysicalDatagramSocket {
    fn poll_recv(
        &self,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.0.poll_recv(context, buffer)
    }

    fn poll_recv_from(
        &self,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<SocketAddr>> {
        self.0.poll_recv_from(context, buffer)
    }

    fn poll_recv_ready(
        &self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.0.poll_recv_ready(context)
    }
}

impl DatagramSend for PhysicalDatagramSocket {
    fn poll_send(
        &self,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.0.poll_send(context, buffer)
    }

    fn poll_send_to(
        &self,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
        target: SocketAddr,
    ) -> std::task::Poll<io::Result<usize>> {
        self.0.poll_send_to(context, buffer, target)
    }

    fn poll_send_ready(
        &self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.0.poll_send_ready(context)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpCloseReason {
    Open,
    Stopped,
    Idle,
}

impl UdpCloseReason {
    fn error(self) -> io::Error {
        let (kind, message) = match self {
            Self::Open => (io::ErrorKind::NotConnected, "UDP物理关联已关闭"),
            Self::Stopped => (io::ErrorKind::Interrupted, "SS转发会话已停止"),
            Self::Idle => (io::ErrorKind::TimedOut, "UDP物理关联空闲超时"),
        };
        io::Error::new(kind, message)
    }
}

struct UdpSession {
    client: SsProxyClient,
    endpoint: SocketAddr,
    local_addr: SocketAddr,
    proxy: Mutex<Option<Arc<ProxySocket<PhysicalDatagramSocket>>>>,
    next_packet_id: AtomicU64,
    receive_buffer: AsyncMutex<Vec<u8>>,
    replay: Mutex<ServerReplay>,
    client_session_id: u64,
    created_at: Instant,
    last_active_ms: AtomicU64,
    close_sender: watch::Sender<UdpCloseReason>,
    close_receiver: watch::Receiver<UdpCloseReason>,
}

impl UdpSession {
    fn stop(&self) {
        if *self.close_receiver.borrow() == UdpCloseReason::Open {
            self.close_sender.send_replace(UdpCloseReason::Stopped);
        }
        self.proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    fn proxy(&self) -> io::Result<Arc<ProxySocket<PhysicalDatagramSocket>>> {
        self.proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .cloned()
            .ok_or_else(|| self.close_receiver.borrow().error())
    }

    fn update_activity(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.created_at).as_millis() as u64;
        self.last_active_ms.store(ms, Ordering::Relaxed);
    }

    fn idle_deadline(&self) -> Instant {
        self.created_at
            + Duration::from_millis(self.last_active_ms.load(Ordering::Relaxed))
            + UDP_IDLE_TIMEOUT
    }

    fn ensure_open(&self) -> io::Result<()> {
        if self.client.is_stopped() {
            return Err(UdpCloseReason::Stopped.error());
        }
        let reason = *self.close_receiver.borrow();
        if reason != UdpCloseReason::Open {
            return Err(reason.error());
        }
        if Instant::now() >= self.idle_deadline() {
            return Err(UdpCloseReason::Idle.error());
        }
        Ok(())
    }
}

impl ManagedSession for UdpSession {
    fn stop(&self) {
        UdpSession::stop(self);
    }
}

/// 建立一个直接收发SS UDP数据报的关联。
pub async fn open_udp(client: &SsProxyClient) -> io::Result<UdpAssociation> {
    if client.is_stopped() {
        return Err(UdpCloseReason::Stopped.error());
    }
    let server_config = client.server_config()?;
    open_udp_with_server_config(client, server_config).await
}

/// 使用指定服务端配置建立 SS UDP 关联，供单用户与多用户出站共用。
pub(crate) async fn open_udp_with_server_config(
    client: &SsProxyClient,
    server_config: &shadowsocks::config::ServerConfig,
) -> io::Result<UdpAssociation> {
    let endpoint = client.config().endpoint();
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SS代理UDP端点无效",
        ));
    }

    let socket = Arc::new(bind_udp_socket(endpoint)?);
    socket.connect(endpoint).await?;
    let local_addr = socket.local_addr()?;
    let client_session_id = client.allocate_client_id()?;
    let proxy = Arc::new(ProxySocket::from_socket(
        UdpSocketType::Client,
        client_context(),
        server_config,
        PhysicalDatagramSocket(socket),
    ));
    let (close_sender, close_receiver) = watch::channel(UdpCloseReason::Open);
    let session = Arc::new(UdpSession {
        client: client.clone(),
        endpoint,
        local_addr,
        proxy: Mutex::new(Some(proxy)),
        next_packet_id: AtomicU64::new(0),
        receive_buffer: AsyncMutex::new(vec![0_u8; UDP_SCRATCH_BYTES]),
        replay: Mutex::new(ServerReplay::new()),
        client_session_id,
        created_at: Instant::now(),
        last_active_ms: AtomicU64::new(0),
        close_sender,
        close_receiver,
    });
    let managed: Arc<dyn ManagedSession> = session.clone();
    if let Err(error) = client.register_session(&managed) {
        session.stop();
        return Err(error);
    }
    Ok(UdpAssociation { session })
}

/// 一个SS UDP关联；每次send/recv直接操作协议socket，不提交后台数据报队列。
pub struct UdpAssociation {
    session: Arc<UdpSession>,
}

impl UdpAssociation {
    pub fn local_addr(&self) -> SocketAddr {
        self.session.local_addr
    }

    /// 直接向SS代理提交一个逐包目标的数据报。
    pub async fn send(&self, target: Target, payload: &[u8]) -> io::Result<usize> {
        self.session.ensure_open()?;
        let target = target.shadowsocks_address()?;
        let proxy = self.session.proxy()?;
        let packet_id = self.session.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.session.client_session_id;
        control.server_session_id = 0;
        control.packet_id = packet_id;
        control.user = None;
        let mut client_stop = self.session.client.stopped();
        let mut close_rx = self.session.close_receiver.clone();
        let deadline = self.session.idle_deadline();
        let result = tokio::select! {
            biased;
            _ = client_stop.changed() => return Err(UdpCloseReason::Stopped.error()),
            _ = close_rx.changed() => return Err(UdpCloseReason::Stopped.error()),
            _ = sleep_until(deadline) => return Err(UdpCloseReason::Idle.error()),
            result = poll_fn(|context| proxy.poll_send_with_ctrl(
                &target,
                &control,
                payload,
                context,
            )) => result,
        }
        .map_err(proxy_socket_error)?;
        self.session.update_activity(Instant::now());
        Ok(result)
    }

    /// 等待一个来源、client ID及重放检查均有效的数据报。
    pub async fn recv(&self) -> io::Result<ReceivedDatagram> {
        self.session.ensure_open()?;
        let mut client_stop = self.session.client.stopped();
        let mut close_rx = self.session.close_receiver.clone();
        let mut scratch = tokio::select! {
            biased;
            _ = client_stop.changed() => return Err(UdpCloseReason::Stopped.error()),
            _ = close_rx.changed() => return Err(close_rx.borrow().error()),
            receive = self.session.receive_buffer.lock() => receive,
        };
        let proxy = self.session.proxy()?;

        loop {
            let deadline = self.session.idle_deadline();
            let mut buffer = ReadBuf::new(&mut scratch);
            let received = tokio::select! {
                biased;
                _ = client_stop.changed() => return Err(UdpCloseReason::Stopped.error()),
                _ = close_rx.changed() => return Err(UdpCloseReason::Stopped.error()),
                _ = sleep_until(deadline) => {
                    if Instant::now() < self.session.idle_deadline() {
                        continue;
                    }
                    return Err(UdpCloseReason::Idle.error());
                }
                received = poll_fn(|context| proxy.poll_recv_from_with_ctrl(context, &mut buffer)) => received,
            };
            let (payload_len, raw_source, source, _, control) = match received {
                Ok(received) => received,
                Err(ProxySocketError::IoError(error)) => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            if !accept_received_identity(
                self.session.endpoint,
                raw_source,
                self.session.client_session_id,
                control.as_ref(),
                &mut self
                    .session
                    .replay
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                Instant::now(),
            ) {
                continue;
            }
            let source = target_from_address(source)?;
            #[allow(
                clippy::indexing_slicing,
                reason = "poll_recv_from_with_ctrl 保证 payload_len <= filled.len()"
            )]
            let payload = &buffer.filled()[..payload_len];
            self.session.update_activity(Instant::now());
            return Ok(ReceivedDatagram {
                source,
                payload: Bytes::copy_from_slice(payload),
            });
        }
    }

    /// 立即停止关联收发。
    pub(crate) fn stop(&self) {
        self.session.stop();
    }

    /// 停止关联收发并立即返回，不等待已开始的操作退出。
    pub fn close(&self) -> io::Result<()> {
        self.stop();
        Ok(())
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.session.stop();
    }
}

fn accept_received_identity(
    expected_core: SocketAddr,
    raw_source: SocketAddr,
    client_session_id: u64,
    control: Option<&UdpSocketControlData>,
    replay: &mut ServerReplay,
    now: Instant,
) -> bool {
    if raw_source != expected_core {
        return false;
    }
    let Some(control) = control else {
        return false;
    };
    control.client_session_id == client_session_id
        && replay.accept(control.server_session_id, control.packet_id, now)
}

fn target_from_address(address: Address) -> io::Result<Target> {
    match address {
        Address::SocketAddress(address) => Ok(Target::ip(address)),
        Address::DomainNameAddress(host, port) => Target::domain(host, port),
    }
}

fn proxy_socket_error(error: ProxySocketError) -> io::Error {
    match error {
        ProxySocketError::IoError(error) => error,
        other => io::Error::other(format!("SS UDP数据报封装失败：{other}")),
    }
}

#[cfg(test)]
#[path = "udp_test.rs"]
mod tests;
