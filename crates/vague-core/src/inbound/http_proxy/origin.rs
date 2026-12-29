use std::{
    io,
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
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    task::JoinHandle,
    time::Instant,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::body::ReplayableBody;
use super::parse::{ParsedRequest, Scheme};
use super::session::HttpSession;
use crate::outbound::OutboundTarget;
use crate::pipeline::ManagedOutboundIo;
use crate::probe::ProxyVerifyHandle;
use crate::routing::{IpFamily, RouteDecision};
use crate::ss::tcp::TcpCloseHandle;
use crate::tracker::ConnectionGuard;

pub(super) const ORIGIN_PREPARATION_BUDGET: Duration = Duration::from_secs(10);

/// HTTP 上游建连、握手与首响应等待的显式错误分类。
pub(super) enum OriginError {
    SessionCancelled,
    ProbeTimeout(io::Error),
    TrackerClosed(Option<crate::tracker::CloseReason>),
    OtherIo(io::Error),
}

impl OriginError {
    pub(super) fn into_io_error(self) -> io::Error {
        match self {
            Self::SessionCancelled => io::Error::new(io::ErrorKind::Interrupted, "HTTP 会话已停止"),
            Self::TrackerClosed(_) => io::Error::new(io::ErrorKind::Interrupted, "HTTP 连接已被关闭"),
            Self::ProbeTimeout(err) | Self::OtherIo(err) => err,
        }
    }
}

pub(super) struct OriginConnection {
    pub(super) sender: Option<SendRequest<ReplayableBody>>,
    pub(super) driver: Option<JoinHandle<Result<(), hyper::Error>>>,
    pub(super) force_close: watch::Sender<bool>,
    pub(super) ss_close_handle: Option<TcpCloseHandle>,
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
                Ok(Err(error)) => Err(io::Error::other(format!("HTTP 上游 driver 退出异常：{error}"))),
                Err(error) if error.is_cancelled() => Ok(()),
                Err(error) => Err(io::Error::other(format!("HTTP 上游 driver join 失败：{error}"))),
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
    pub(super) async fn connect_origin(
        &self,
        parsed: &ParsedRequest,
        decision: &RouteDecision,
        tls_config: Option<&Arc<rustls::ClientConfig>>,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(OriginConnection, Instant, Option<Instant>), OriginError> {
        if *cancel.borrow() {
            return Err(OriginError::SessionCancelled);
        }
        let tls = prepare_tls_params(parsed, tls_config).map_err(OriginError::OtherIo)?;
        let meta = self.build_connection_meta(&parsed.target, decision);
        let outcome = self
            .pipeline
            .connect_managed_tcp_for_replay(
                decision,
                parsed.target.clone(),
                target_family_hint(&parsed.target),
                meta,
                deadline,
                cancel,
            )
            .await
            .map_err(|err| {
                if *cancel.borrow() {
                    OriginError::SessionCancelled
                } else {
                    OriginError::OtherIo(err.into_io_error())
                }
            })?;
        let managed = outcome.stream;
        let effective_deadline = outcome.effective_deadline;
        let direct_probe_deadline = outcome.direct_probe_deadline;
        if *cancel.borrow() {
            managed.disarm_probe_verify();
            let _ = managed.close_now();
            return Err(OriginError::SessionCancelled);
        }

        // 绑定具名变量 guard 并在整个握手与 OriginConnection 生命周期中持有，禁止提前释放。
        let (managed_io, guard, force_close_tx, force_close_rx, ss_close_handle, probe_verify) =
            managed.into_parts();
        let origin_io = match handshake_origin_tls(
            managed_io,
            tls,
            effective_deadline,
            direct_probe_deadline,
            cancel,
            guard.as_ref(),
        )
        .await
        {
            Ok(io) => io,
            Err(err) => {
                let cancelled = matches!(
                    err,
                    OriginError::SessionCancelled | OriginError::TrackerClosed(_)
                );
                abort_origin_parts(cancelled, &probe_verify, &force_close_tx, &ss_close_handle, guard);
                return Err(err);
            }
        };
        let (sender, driver) = match handshake_origin_http1(
            origin_io,
            effective_deadline,
            direct_probe_deadline,
            cancel,
            guard.as_ref(),
            force_close_rx,
        )
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let cancelled = matches!(
                    err,
                    OriginError::SessionCancelled | OriginError::TrackerClosed(_)
                );
                abort_origin_parts(cancelled, &probe_verify, &force_close_tx, &ss_close_handle, guard);
                return Err(err);
            }
        };
        Ok((
            OriginConnection {
                sender: Some(sender),
                driver: Some(driver),
                force_close: force_close_tx,
                ss_close_handle,
                guard,
                probe_verify,
            },
            effective_deadline,
            direct_probe_deadline,
        ))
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
            server_name(&parsed.target)?,
        ))),
    }
}

async fn handshake_origin_tls(
    managed_io: ManagedOutboundIo,
    tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
    deadline: Instant,
    direct_probe_deadline: Option<Instant>,
    cancel: &mut watch::Receiver<bool>,
    guard: Option<&ConnectionGuard>,
) -> Result<OriginIo, OriginError> {
    let Some((connector, name)) = tls else {
        return Ok(OriginIo::Http(managed_io));
    };
    let wait_deadline = direct_probe_deadline.map_or(deadline, |probe| probe.min(deadline));
    let mut tracker_cancel = guard.map(ConnectionGuard::cancel_signal);
    let stream = tokio::select! {
        biased;
        _ = cancel.changed() => Err(OriginError::SessionCancelled),
        _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
            Err(OriginError::TrackerClosed(guard.and_then(ConnectionGuard::close_reason)))
        }
        result = tokio::time::timeout_at(wait_deadline, connector.connect(name, managed_io)) => match result {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(OriginError::OtherIo(io::Error::new(error.kind(), format!("目标TLS握手失败：{error}")))),
            Err(_) => {
                let err = io::Error::new(io::ErrorKind::TimedOut, "HTTPS目标TLS准备超时");
                if direct_probe_deadline.is_some() {
                    Err(OriginError::ProbeTimeout(err))
                } else {
                    Err(OriginError::OtherIo(err))
                }
            }
        },
    }?;
    Ok(OriginIo::Https(Box::new(stream)))
}

async fn handshake_origin_http1(
    origin_io: OriginIo,
    deadline: Instant,
    direct_probe_deadline: Option<Instant>,
    cancel: &mut watch::Receiver<bool>,
    guard: Option<&ConnectionGuard>,
    mut force_close_rx: watch::Receiver<bool>,
) -> Result<(SendRequest<ReplayableBody>, JoinHandle<Result<(), hyper::Error>>), OriginError> {
    let builder = http1::Builder::new();
    let wait_deadline = direct_probe_deadline.map_or(deadline, |probe| probe.min(deadline));
    let mut tracker_cancel = guard.map(ConnectionGuard::cancel_signal);
    let (sender, connection) = tokio::select! {
        biased;
        _ = cancel.changed() => Err(OriginError::SessionCancelled),
        _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
            Err(OriginError::TrackerClosed(guard.and_then(ConnectionGuard::close_reason)))
        }
        result = tokio::time::timeout_at(wait_deadline, builder.handshake::<_, ReplayableBody>(TokioIo::new(origin_io))) => match result {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(error)) => Err(OriginError::OtherIo(io::Error::other(format!("HTTP上游协议握手失败：{error}")))),
            Err(_) => {
                let err = io::Error::new(io::ErrorKind::TimedOut, "HTTP上游协议准备超时");
                if direct_probe_deadline.is_some() {
                    Err(OriginError::ProbeTimeout(err))
                } else {
                    Err(OriginError::OtherIo(err))
                }
            }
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
    request: Request<ReplayableBody>,
) -> io::Result<Response<Incoming>> {
    let sender = origin
        .sender
        .as_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "HTTP 上游已关闭"))?;
    sender
        .send_request(request)
        .await
        .map_err(|error| io::Error::other(format!("HTTP 上游请求失败：{error}")))
}

fn platform_tls_config() -> io::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    match CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .and_then(rustls_platform_verifier::BuilderVerifierExt::with_platform_verifier)
            .map(|builder| Arc::new(builder.with_no_client_auth()))
            .map_err(|error| format!("系统TLS验证器不可用：{error}"))
    }) {
        Ok(config) => Ok(Arc::clone(config)),
        Err(message) => Err(io::Error::other(message.clone())),
    }
}

pub(super) fn server_name(target: &OutboundTarget) -> io::Result<rustls::pki_types::ServerName<'static>> {
    match target {
        OutboundTarget::Ip(address) => Ok(rustls::pki_types::ServerName::IpAddress(address.ip().into())),
        OutboundTarget::Domain { host, .. } => rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, format!("HTTPS目标域名无效：{error}"))),
    }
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
