use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};

use dnsbox::{Class as WireClass, Flags, MessageBuilder, NameBuf, Rtype};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, duplex};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::{CountedClient, TcpFlowOperations, TcpFlowStream};
use crate::dns::DnsTcpSession;
use crate::inbound::tun::TunFlowDecision;
use crate::outbound::{
    DirectOutbound, OutboundError, OutboundTarget, OutboundTcpStream, RejectOutbound, RejectOutcome,
};
use crate::pipeline::{CorePipeline, ManagedTcpStream};
use crate::routing::{DomainResolver, IpFamily, ResolveFuture, RouteAction, TrackPolicy};
use crate::ss::{SsProxyClient, Target};
use crate::tracker::{CloseCallback, ConnectionTracker, MaybeTrackedIo, TrackedIo};
use crate::tun_flow::{TunSessionContext, TunSessionId};

pub struct MemoryTcpFlow {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub stream: tokio::io::DuplexStream,
}

impl MemoryTcpFlow {
    pub fn new(
        source: SocketAddr,
        destination: SocketAddr,
        capacity: usize,
    ) -> (Self, tokio::io::DuplexStream) {
        let (stream, peer) = duplex(capacity);
        (Self { source, destination, stream }, peer)
    }
}

impl AsyncRead for MemoryTcpFlow {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for MemoryTcpFlow {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

impl TcpFlowStream for MemoryTcpFlow {
    fn source(&self) -> SocketAddr {
        self.source
    }

    fn destination(&self) -> SocketAddr {
        self.destination
    }
}

pub struct StubResolver;

impl DomainResolver for StubResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        Box::pin(async move { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

pub struct StubTcpOps {
    pub decision: TunFlowDecision,
    pub tracker: Arc<ConnectionTracker>,
    pub ss_client: Option<SsProxyClient>,
    pub connect_attempts: AtomicUsize,
    pub dns_calls: AtomicUsize,
    pub real_dns_calls: AtomicUsize,
}

impl StubTcpOps {
    pub fn new(
        decision: TunFlowDecision,
        tracker: Arc<ConnectionTracker>,
        ss_client: Option<SsProxyClient>,
    ) -> Self {
        Self {
            decision,
            tracker,
            ss_client,
            connect_attempts: AtomicUsize::new(0),
            dns_calls: AtomicUsize::new(0),
            real_dns_calls: AtomicUsize::new(0),
        }
    }
}

impl TcpFlowOperations for StubTcpOps {
    fn resolve<'a>(
        &'a self,
        _original: crate::routing::process_exclusion::FlowEndpoints,
        _deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>> {
        let decision = self.decision.clone();
        Box::pin(async move { Ok(decision) })
    }

    fn connect_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        target: OutboundTarget,
        resolved_ips: &'a [IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<OutboundTcpStream, OutboundError>> {
        self.connect_attempts.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            match action {
                RouteAction::Direct => DirectOutbound::system(Arc::new(StubResolver))
                    .connect_tcp_with_deadline_and_cancel(target, resolved_ips, family_hint, deadline, cancel)
                    .await
                    .map(OutboundTcpStream::Direct)
                    .map_err(OutboundError::Io),
                RouteAction::Proxy(_) => {
                    let client = self.ss_client.as_ref().ok_or_else(|| OutboundError::Io(io::Error::other("缺少 SS 客户端")))?;
                    let ss_target = match target {
                        OutboundTarget::Domain { host, port } => Target::domain(host, port)?,
                        OutboundTarget::Ip(addr) => Target::ip(addr),
                    };
                    client.connect_tcp_with_deadline_and_cancel(ss_target, deadline, cancel).await.map(OutboundTcpStream::Ss).map_err(OutboundError::Io)
                }
                RouteAction::Reject => Err(OutboundError::Rejected),
                RouteAction::RejectDrop => Err(OutboundError::Dropped),
            }
        })
    }

    fn connect_managed_tcp<'a>(
        &'a self,
        flow: &'a TunFlowDecision,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<ManagedTcpStream, OutboundError>> {
        let family_hint = flow.ip_family_hint();
        Box::pin(async move {
            let stream = self.connect_tcp(flow.action(), flow.target.clone(), &flow.decision.resolved_ips, family_hint, flow.deadline, cancel).await?;
            Ok(self.attach_tcp_tracking(stream, flow))
        })
    }

    fn attach_tcp_tracking(
        &self,
        stream: OutboundTcpStream,
        flow: &TunFlowDecision,
    ) -> ManagedTcpStream {
        if flow.decision.track_policy == TrackPolicy::Untracked {
            return ManagedTcpStream::untracked(stream);
        }
        let mut meta = flow.connection_meta(crate::tracker::NetworkType::Tcp);
        if meta.destination_ip.is_none()
            && let OutboundTcpStream::Direct(tcp) = &stream
        {
            meta.destination_ip = tcp.peer_addr().ok().map(|addr| addr.ip());
        }
        let ss_close_handle = match &stream {
            OutboundTcpStream::Direct(_) => None,
            OutboundTcpStream::Ss(conn) => Some(conn.close_handle()),
        };
        let (force_close_tx, force_close_rx) = watch::channel(false);
        let cb_tx = force_close_tx.clone();
        let cb_ss = ss_close_handle.clone();
        let close_cb: CloseCallback = Arc::new(move || {
            cb_tx.send_replace(true);
            if let Some(handle) = &cb_ss {
                handle.close();
            }
        });
        let guard = self.tracker.register(meta, Some(close_cb));
        let io = MaybeTrackedIo::Tracked(TrackedIo::new(
            crate::probe::ProxyVerifyIo::new_untracked(stream),
            guard.counter(),
        ));
        ManagedTcpStream::from_parts(io, Some(guard), force_close_tx, force_close_rx, ss_close_handle, None)
    }

    fn reject_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<RejectOutcome>> {
        Box::pin(RejectOutbound.reject_tcp(action, client))
    }

    fn serve_dns<'a>(
        &'a self,
        _dns: DnsTcpSession,
        _client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>> {
        self.dns_calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok(()) })
    }

    fn serve_real_dns<'a>(
        &'a self,
        _dns: DnsTcpSession,
        _client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>> {
        self.real_dns_calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok(()) })
    }
}

pub fn test_tcp_session() -> (watch::Sender<bool>, TunSessionContext) {
    let (stop, receiver) = watch::channel(false);
    (stop, TunSessionContext::new(TunSessionId::test_id(42), receiver))
}

pub struct TestIo<S> {
    inner: S,
    writes: Arc<AtomicUsize>,
    dropped: Option<oneshot::Sender<()>>,
}

impl<S> TestIo<S> {
    pub fn new(inner: S, writes: Arc<AtomicUsize>, dropped: oneshot::Sender<()>) -> Self {
        Self { inner, writes, dropped: Some(dropped) }
    }
}

impl<S> Drop for TestIo<S> {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TestIo<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TestIo<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.writes.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn build_tcp_dns_frame(id: u16, domain: &str) -> Vec<u8> {
    let name = NameBuf::from_str(domain).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    builder.push_question(&name, Rtype::A, WireClass::IN).unwrap();
    let wire = builder.finish();
    let mut frame = Vec::with_capacity(2 + wire.len());
    frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    frame.extend_from_slice(&wire);
    frame
}

pub fn setup_tun_probe_pipeline(tag: &str, low_speed_enabled: bool) -> (std::path::PathBuf, CorePipeline) {
    let dir = std::env::temp_dir().join(format!("vague_tun_tcp_probe_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();
    let paths = crate::routing::RoutingPaths::from_data_dir(&dir);
    std::fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(
        &paths.probe_config_yaml,
        format!("enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: {low_speed_enabled}\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n"),
    )
    .unwrap();
    let pipeline = CorePipeline::new(paths, crate::routing::RoutingMode::Rule);
    (dir, pipeline)
}

pub struct PendingClientStream {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub sent_req: bool,
    pub eof_sent: bool,
    pub outgoing: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for PendingClientStream {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.sent_req {
            self.sent_req = true;
            buf.put_slice(b"GET /slow HTTP/1.1\r\n\r\n");
            return Poll::Ready(Ok(()));
        }
        if !self.eof_sent {
            self.eof_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PendingClientStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.outgoing.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl TcpFlowStream for PendingClientStream {
    fn source(&self) -> SocketAddr {
        self.source
    }

    fn destination(&self) -> SocketAddr {
        self.destination
    }
}
