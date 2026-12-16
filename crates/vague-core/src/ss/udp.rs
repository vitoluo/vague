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
    ensure_min_udp_send_buffer(socket2::SockRef::from(&socket))?;
    socket.bind(&socket2::SockAddr::from(SocketAddr::new(endpoint.ip(), 0)))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn ensure_min_udp_send_buffer(socket: socket2::SockRef<'_>) -> io::Result<()> {
    ensure_min_udp_send_buffer_inner(socket)
}

fn ensure_min_udp_send_buffer_inner(socket: socket2::SockRef<'_>) -> io::Result<()> {
    if socket.send_buffer_size()? < UDP_SEND_BUFFER_BYTES {
        socket.set_send_buffer_size(UDP_SEND_BUFFER_BYTES)?;
        if socket.send_buffer_size()? < UDP_SEND_BUFFER_BYTES {
            return Err(io::Error::other("UDP发送缓冲区未达到要求大小"));
        }
    }
    Ok(())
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
    PacketIdExhausted,
}

impl UdpCloseReason {
    fn error(self) -> io::Error {
        let (kind, message) = match self {
            Self::Open => (io::ErrorKind::NotConnected, "UDP物理关联已关闭"),
            Self::Stopped => (io::ErrorKind::Interrupted, "SS转发会话已停止"),
            Self::Idle => (io::ErrorKind::TimedOut, "UDP物理关联空闲超时"),
            Self::PacketIdExhausted => (io::ErrorKind::Interrupted, "UDP身份包序号已耗尽"),
        };
        io::Error::new(kind, message)
    }
}

struct PacketSequence {
    next: u64,
    exhausted: bool,
}

impl PacketSequence {
    fn new() -> Self {
        Self {
            next: 0,
            exhausted: false,
        }
    }

    fn take(&mut self) -> Option<u64> {
        if self.exhausted {
            return None;
        }
        let packet_id = self.next;
        if packet_id == u64::MAX {
            self.exhausted = true;
        } else {
            self.next += 1;
        }
        Some(packet_id)
    }
}

struct UdpSession {
    client: SsProxyClient,
    endpoint: SocketAddr,
    local_addr: SocketAddr,
    proxy: Mutex<Option<Arc<ProxySocket<PhysicalDatagramSocket>>>>,
    sequence: AsyncMutex<PacketSequence>,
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }

    fn proxy(&self) -> io::Result<Arc<ProxySocket<PhysicalDatagramSocket>>> {
        self.proxy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
    if client.is_stopped() {
        return Err(UdpCloseReason::Stopped.error());
    }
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
        sequence: AsyncMutex::new(PacketSequence::new()),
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
        let mut sequence = self.session.sequence.lock().await;
        let packet_id = sequence
            .take()
            .ok_or_else(|| UdpCloseReason::PacketIdExhausted.error())?;
        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.session.client_session_id;
        control.server_session_id = 0;
        control.packet_id = packet_id;
        control.user = None;
        let mut client_stop = self.session.client.stopped();
        let mut close_rx = self.session.close_receiver.clone();
        if *client_stop.borrow() {
            return Err(UdpCloseReason::Stopped.error());
        }
        if *close_rx.borrow() != UdpCloseReason::Open {
            return Err(close_rx.borrow().error());
        }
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
        if result != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SS UDP数据报发送长度不完整",
            ));
        }
        self.session.update_activity(Instant::now());
        Ok(result)
    }

    /// 等待一个来源、client ID及重放检查均有效的数据报。
    pub async fn recv(&self) -> io::Result<ReceivedDatagram> {
        self.session.ensure_open()?;
        let mut client_stop = self.session.client.stopped();
        let mut close_rx = self.session.close_receiver.clone();
        if *client_stop.borrow() {
            return Err(UdpCloseReason::Stopped.error());
        }
        if *close_rx.borrow() != UdpCloseReason::Open {
            return Err(close_rx.borrow().error());
        }
        let mut scratch = tokio::select! {
            biased;
            _ = client_stop.changed() => return Err(UdpCloseReason::Stopped.error()),
            _ = close_rx.changed() => return Err(close_rx.borrow().error()),
            receive = self.session.receive_buffer.lock() => receive,
        };
        self.session.ensure_open()?;
        let proxy = self.session.proxy()?;

        loop {
            self.session.ensure_open()?;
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
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
                Instant::now(),
            ) {
                continue;
            }
            let source = target_from_address(source)?;
            let payload = buffer
                .filled()
                .get(..payload_len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SS UDP响应长度无效"))?;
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
    pub async fn close(&self) -> io::Result<()> {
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
        _ => io::Error::other("SS UDP数据报封装失败"),
    }
}

#[cfg(test)]
#[path = "udp_test.rs"]
mod tests;
