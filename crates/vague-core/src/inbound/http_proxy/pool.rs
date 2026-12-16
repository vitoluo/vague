use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use hyper::{
    Request, Response,
    body::Incoming,
    client::conn::http1::{self, SendRequest},
};
use hyper_util::rt::TokioIo;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    task::JoinHandle,
    time::Instant,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::body::GateBody;
use super::parse::{ParsedRequest, Scheme, canonical_host};
use super::session::HttpSession;
use crate::outbound::{OutboundTarget, SsOutbound};
use crate::pipeline::ManagedOutboundIo;
use crate::probe::ProxyVerifyHandle;
use crate::routing::{IpFamily, RouteAction, RouteDecision};
use crate::ss::tcp::TcpCloseHandle;
use crate::tracker::ConnectionGuard;

pub(super) const ORIGIN_PREPARATION_BUDGET: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(super) struct PoolKey {
    scheme: Scheme,
    host: String,
    port: u16,
    action: RouteAction,
    pub(super) route_generation: u64,
}

pub(super) struct OriginConnection {
    pub(super) sender: Option<SendRequest<GateBody>>,
    pub(super) driver: Option<JoinHandle<Result<(), hyper::Error>>>,
    pub(super) force_close: watch::Sender<bool>,
    pub(super) ss_close_handle: Option<TcpCloseHandle>,
    pub(super) ss_outbound: Option<Arc<SsOutbound>>,
    pub(super) guard: Option<ConnectionGuard>,
    pub(super) probe_verify: Option<ProxyVerifyHandle>,
}

impl Drop for OriginConnection {
    fn drop(&mut self) {
        if let Some(handle) = &self.probe_verify {
            handle.disarm();
        }
        self.sender.take();
        self.force_close.send_replace(true);
        if let Some(handle) = self.ss_close_handle.take() {
            handle.close();
        }
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
        self.guard.take();
    }
}

impl OriginConnection {
    pub(super) async fn close_cancelled(self) -> io::Result<()> {
        if let Some(handle) = &self.probe_verify {
            handle.disarm();
        }
        self.close().await
    }

    pub(super) async fn close(mut self) -> io::Result<()> {
        self.sender.take();
        self.force_close.send_replace(true);
        if let Some(handle) = self.ss_close_handle.take() {
            handle.close();
        }
        let result = if let Some(driver) = self.driver.take() {
            match driver.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(io::Error::other("HTTP 上游 driver 退出异常")),
                Err(error) if error.is_cancelled() => Ok(()),
                Err(_) => Err(io::Error::other("HTTP 上游 driver join 失败")),
            }
        } else {
            Ok(())
        };
        self.guard.take();
        result
    }
}

pub(super) enum OriginIo {
    Http(ManagedOutboundIo),
    Https(Box<TlsStream<ManagedOutboundIo>>),
}

impl AsyncRead for OriginIo {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_read(context, buffer),
        }
    }
}

impl AsyncWrite for OriginIo {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_write(context, buffer),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_write(context, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_flush(context),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_shutdown(context),
        }
    }
}

impl HttpSession {
    pub(super) async fn evict_stale_origin(&self, current_generation: u64) {
        let stale = {
            let mut state = self.state.lock().await;
            match state.origin.as_ref() {
                Some((key, _)) if key.route_generation != current_generation => state.origin.take(),
                _ => None,
            }
        };
        if let Some((_, origin)) = stale {
            let _ = origin.close_cancelled().await;
        }
    }

    pub(super) fn is_origin_reusable(&self, key: &PoolKey, origin: &OriginConnection) -> bool {
        if key.route_generation != self.pipeline.active_routes().generation()
            || *origin.force_close.borrow()
            || origin.guard.as_ref().is_some_and(ConnectionGuard::is_cancelled)
        {
            return false;
        }
        if matches!(key.action, RouteAction::Proxy(_)) {
            let Some(expected_ss) = origin.ss_outbound.as_ref() else {
                return false;
            };
            let Some(current_ss) = self.pipeline.ss_outbound() else {
                return false;
            };
            if !Arc::ptr_eq(expected_ss, &current_ss) || current_ss.is_stopped() {
                return false;
            }
        }
        true
    }

    pub(super) async fn take_origin(
        &self,
        key: &PoolKey,
        parsed: &ParsedRequest,
        decision: &RouteDecision,
        tls_config: Option<&Arc<rustls::ClientConfig>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> io::Result<OriginConnection> {
        let cached = self.state.lock().await.origin.take();
        if let Some((cached_key, mut connection)) = cached {
            if &cached_key == key && self.is_origin_reusable(key, &connection) {
                let ready = wait_origin_ready(&mut connection, cancel).await;
                if ready && self.is_origin_reusable(key, &connection) {
                    return Ok(connection);
                }
            }
            let _ = connection.close_cancelled().await;
        }
        if *cancel.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "HTTP 会话已停止",
            ));
        }
        self.connect_origin(parsed, decision, tls_config, cancel).await
    }

    pub(super) async fn put_origin(&self, key: PoolKey, connection: OriginConnection) {
        let previous = self.state.lock().await.origin.replace((key, connection));
        if let Some((_, previous)) = previous {
            let _ = previous.close_cancelled().await;
        }
    }

    async fn connect_origin(
        &self,
        parsed: &ParsedRequest,
        decision: &RouteDecision,
        tls_config: Option<&Arc<rustls::ClientConfig>>,
        cancel: &mut watch::Receiver<bool>,
    ) -> io::Result<OriginConnection> {
        let deadline = Instant::now() + ORIGIN_PREPARATION_BUDGET;
        let tls = prepare_tls_params(parsed, tls_config)?;
        let ss_outbound = matches!(decision.action, RouteAction::Proxy(_))
            .then(|| self.pipeline.ss_outbound())
            .flatten();
        let meta = self.build_connection_meta(&parsed.target, decision);
        let managed = self
            .pipeline
            .connect_managed_tcp_deferred(
                decision,
                parsed.target.clone(),
                target_family_hint(&parsed.target),
                meta,
                deadline,
                cancel,
            )
            .await
            .map_err(crate::outbound::OutboundError::into_io_error)?;
        if *cancel.borrow() {
            managed.disarm_probe_verify();
            let _ = managed.close_now().await;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "HTTP 会话已停止"));
        }

        // 绑定具名变量 guard 并在整个握手与 OriginConnection 生命周期中持有，禁止提前释放。
        let (managed_io, guard, force_close_tx, force_close_rx, ss_close_handle, probe_verify) =
            managed.into_parts();
        let origin_io = match handshake_origin_tls(
            managed_io,
            tls,
            deadline,
            cancel,
            guard.as_ref(),
        )
        .await
        {
            Ok(io) => io,
            Err((cancelled, err)) => {
                abort_origin_parts(cancelled, &probe_verify, &force_close_tx, &ss_close_handle, guard);
                return Err(err);
            }
        };
        let (sender, driver) = match handshake_origin_http1(
            origin_io,
            deadline,
            cancel,
            guard.as_ref(),
            force_close_rx,
        )
        .await
        {
            Ok(pair) => pair,
            Err((cancelled, err)) => {
                abort_origin_parts(cancelled, &probe_verify, &force_close_tx, &ss_close_handle, guard);
                return Err(err);
            }
        };
        Ok(OriginConnection {
            sender: Some(sender),
            driver: Some(driver),
            force_close: force_close_tx,
            ss_close_handle,
            ss_outbound,
            guard,
            probe_verify,
        })
    }
}

async fn wait_origin_ready(
    connection: &mut OriginConnection,
    cancel: &mut watch::Receiver<bool>,
) -> bool {
    if !connection
        .driver
        .as_ref()
        .is_some_and(|driver| !driver.is_finished())
        || *cancel.borrow()
    {
        return false;
    }
    tokio::select! {
        changed = cancel.changed() => {
            let _ = changed;
            false
        }
        ready = async {
            match connection.sender.as_mut() {
                Some(sender) => sender.ready().await.is_ok(),
                None => false,
            }
        } => ready,
    }
}

fn prepare_tls_params(
    parsed: &ParsedRequest,
    tls_config: Option<&Arc<rustls::ClientConfig>>,
) -> io::Result<Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>> {
    match parsed.scheme {
        Scheme::Http => Ok(None),
        Scheme::Https => Ok(Some((
            TlsConnector::from(match tls_config {
                Some(config) => Arc::clone(config),
                None => platform_tls_config()?,
            }),
            server_name(parsed.authority.host())?,
        ))),
    }
}

async fn handshake_origin_tls(
    managed_io: ManagedOutboundIo,
    tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    guard: Option<&ConnectionGuard>,
) -> Result<OriginIo, (bool, io::Error)> {
    let Some((connector, name)) = tls else {
        return Ok(OriginIo::Http(managed_io));
    };
    let mut tracker_cancel = guard.map(ConnectionGuard::cancel_signal);
    let stream = tokio::select! {
        biased;
        _ = cancel.changed() => Err((true, io::Error::new(io::ErrorKind::Interrupted, "HTTP会话已停止"))),
        _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
            Err((true, io::Error::new(io::ErrorKind::Interrupted, "HTTP连接已被关闭")))
        }
        result = tokio::time::timeout_at(deadline, connector.connect(name, managed_io)) => match result {
            Ok(result) => result.map_err(|_| (false, io::Error::other("目标TLS证书验证失败"))),
            Err(_) => Err((false, io::Error::new(io::ErrorKind::TimedOut, "HTTPS目标TLS准备超时"))),
        },
    }?;
    Ok(OriginIo::Https(Box::new(stream)))
}

async fn handshake_origin_http1(
    origin_io: OriginIo,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    guard: Option<&ConnectionGuard>,
    mut force_close_rx: watch::Receiver<bool>,
) -> Result<(SendRequest<GateBody>, JoinHandle<Result<(), hyper::Error>>), (bool, io::Error)> {
    let builder = http1::Builder::new();
    let mut tracker_cancel = guard.map(ConnectionGuard::cancel_signal);
    let (sender, connection) = tokio::select! {
        biased;
        _ = cancel.changed() => Err((true, io::Error::new(io::ErrorKind::Interrupted, "HTTP会话已停止"))),
        _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
            Err((true, io::Error::new(io::ErrorKind::Interrupted, "HTTP连接已被关闭")))
        }
        result = tokio::time::timeout_at(deadline, builder.handshake::<_, GateBody>(TokioIo::new(origin_io))) => match result {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(_)) => Err((false, io::Error::other("HTTP上游协议握手失败"))),
            Err(_) => Err((false, io::Error::new(io::ErrorKind::TimedOut, "HTTP上游协议准备超时"))),
        },
    }?;
    let driver = tokio::spawn(async move {
        let mut conn = Box::pin(connection.with_upgrades());
        tokio::select! {
            biased;
            _ = force_close_rx.changed() => Ok(()),
            res = &mut conn => res,
        }
    });
    Ok((sender, driver))
}

fn abort_origin_parts(
    cancelled: bool,
    probe_verify: &Option<ProxyVerifyHandle>,
    force_close_tx: &watch::Sender<bool>,
    ss_close_handle: &Option<TcpCloseHandle>,
    guard: Option<ConnectionGuard>,
) {
    if cancelled && let Some(handle) = probe_verify {
        handle.disarm();
    }
    force_close_tx.send_replace(true);
    if let Some(handle) = ss_close_handle {
        handle.close();
    }
    drop(guard);
}

pub(super) async fn send_request(
    origin: &mut OriginConnection,
    request: Request<GateBody>,
) -> io::Result<Response<Incoming>> {
    let sender = origin
        .sender
        .as_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "HTTP 上游已关闭"))?;
    sender
        .send_request(request)
        .await
        .map_err(|_| io::Error::other("HTTP 上游请求失败"))
}

fn platform_tls_config() -> io::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, ()>> = OnceLock::new();
    match CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .and_then(|builder| builder.with_platform_verifier())
            .map(|builder| Arc::new(builder.with_no_client_auth()))
            .map_err(|_| ())
    }) {
        Ok(config) => Ok(Arc::clone(config)),
        Err(()) => Err(io::Error::other("系统TLS验证器不可用")),
    }
}

pub(super) fn server_name(host: &str) -> io::Result<rustls::pki_types::ServerName<'static>> {
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = unwrapped.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(address.into()));
    }
    if unwrapped != host {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTPS目标IP地址无效",
        ));
    }
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "HTTPS目标域名无效"))
}

pub(super) async fn wait_optional_watch(rx: &mut Option<watch::Receiver<bool>>) {
    match rx.as_mut() {
        Some(rx) => {
            let _ = rx.changed().await;
        }
        None => std::future::pending().await,
    }
}

pub(super) fn target_family_hint(target: &OutboundTarget) -> Option<IpFamily> {
    match target {
        OutboundTarget::Domain { .. } => None,
        OutboundTarget::Ip(address) => Some(if address.is_ipv4() {
            IpFamily::V4
        } else {
            IpFamily::V6
        }),
    }
}

pub(super) fn pool_key(
    parsed: &ParsedRequest,
    action: RouteAction,
    route_generation: u64,
) -> PoolKey {
    PoolKey {
        scheme: parsed.scheme,
        host: canonical_host(parsed.authority.host()),
        port: parsed
            .authority
            .port_u16()
            .unwrap_or_else(|| parsed.scheme.port()),
        action,
        route_generation,
    }
}
