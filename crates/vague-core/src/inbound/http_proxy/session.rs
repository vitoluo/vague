use std::{
    error::Error,
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use http::{
    Request, Response, StatusCode,
    header::{self, HeaderValue},
};
use hyper::{
    body::{Body as HyperBody, Incoming},
    server::conn::http1 as server_http1,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::Instant,
};

use super::body::{
    CancellationSignal, GATE_OPEN, GATE_WAITING, GateBody, GateControl, ReplayableBody,
    SessionBody, collect_replayable_body,
};
use super::parse::{ParsedRequest, RequestKind, header_has_token, local_response, parse_request, sanitize_response_headers};
use super::origin::{
    ORIGIN_PREPARATION_BUDGET, OriginConnection, OriginError, send_request, target_family_hint,
    wait_optional_watch,
};
use super::tunnel::{TunnelTracker, run_connect_tunnel, run_http_upgrade};
use crate::outbound::{OutboundTarget, RejectOutcome, RejectOutbound};
use crate::pipeline::CorePipeline;
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::ProcessInfo;
use crate::routing::{FlowProtocol, InboundKind, IpFamily, RouteDecision, RouteRequest};
use crate::tracker::{ConnectionMeta, InboundType, NetworkType};

pub(super) const REJECT_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(super) struct DropConnectionError;

impl fmt::Display for DropConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("连接已被路由规则静默丢弃")
    }
}

impl Error for DropConnectionError {}

#[derive(Default)]
pub(super) struct SessionState {
    pub(super) tasks: JoinSet<io::Result<()>>,
}

pub(super) struct HttpSession {
    pub(super) pipeline: CorePipeline,
    client_addr: SocketAddr,
    process: Option<ProcessInfo>,
    cancel: watch::Sender<bool>,
    cancellation: Arc<CancellationSignal>,
    request_gate: Arc<Semaphore>,
    pub(super) tunnels: Arc<TunnelTracker>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    reject_write_timeout: Duration,
    reject_deadline: Mutex<Option<Instant>>,
    reject_notify: tokio::sync::Notify,
    dropped_by_rule: AtomicBool,
    pub(super) state: tokio::sync::Mutex<SessionState>,
}

enum LoopOutcome {
    Finished(Result<(), hyper::Error>),
    Shutdown,
    RejectTimedOut,
}

/// 处理单个 HTTP 代理 TCP 客户端连接。
pub async fn serve(
    client: TcpStream,
    listener_shutdown: watch::Receiver<bool>,
    pipeline: CorePipeline,
) -> io::Result<()> {
    serve_inner(client, listener_shutdown, pipeline, None).await
}

/// 使用调用方提供的 TLS 客户端配置处理 HTTP 代理连接。
pub async fn serve_with_tls_config(
    client: TcpStream,
    listener_shutdown: watch::Receiver<bool>,
    pipeline: CorePipeline,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<()> {
    serve_inner(client, listener_shutdown, pipeline, Some(tls_config)).await
}

async fn serve_inner(
    client: TcpStream,
    listener_shutdown: watch::Receiver<bool>,
    pipeline: CorePipeline,
    tls_config: Option<Arc<rustls::ClientConfig>>,
) -> io::Result<()> {
    let peer_addr = client.peer_addr()?;
    let local_addr = client.local_addr()?;
    serve_io_with_options(
        client,
        peer_addr,
        local_addr,
        listener_shutdown,
        pipeline,
        tls_config,
        REJECT_WRITE_TIMEOUT,
    )
    .await
}

pub(crate) async fn serve_io_with_options<C>(
    client: C,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    mut listener_shutdown: watch::Receiver<bool>,
    pipeline: CorePipeline,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    reject_write_timeout: Duration,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let endpoints = FlowEndpoints::from_tcp(peer_addr, local_addr).canonicalized();
    let Some(process) = lookup_loopback_process(&pipeline, endpoints, &mut listener_shutdown).await else {
        return Ok(());
    };
    let session = Arc::new(HttpSession::new(
        pipeline.clone(),
        endpoints.source,
        process,
        tls_config,
        reject_write_timeout,
    ));
    let service = hyper::service::service_fn({
        let session = Arc::clone(&session);
        move |request| {
            let session = Arc::clone(&session);
            async move { Box::pin(session.handle(request)).await }
        }
    });
    let mut builder = server_http1::Builder::new();
    builder.keep_alive(true);
    let mut connection = Box::pin(
        builder
            .serve_connection(TokioIo::new(client), service)
            .with_upgrades(),
    );
    let outcome = run_session_loop(&session, &mut listener_shutdown, &mut connection).await;
    finalize_session_outcome(outcome, connection, &session, &mut listener_shutdown).await
}

async fn lookup_loopback_process(
    pipeline: &CorePipeline,
    endpoints: FlowEndpoints,
    listener_shutdown: &mut watch::Receiver<bool>,
) -> Option<Option<ProcessInfo>> {
    if !endpoints.source.ip().is_loopback() {
        return Some(None);
    }
    let found = tokio::select! {
        biased;
        changed = listener_shutdown.changed() => {
            let _ = changed;
            return None;
        }
        result = pipeline.lookup_process(endpoints) => result,
    };
    if found.is_none() {
        crate::log::warning(format_args!(
            "HTTP 代理查询回环客户端进程信息失败 peer={} local={}，已忽略进程规则",
            endpoints.source, endpoints.destination,
        ));
    }
    Some(found)
}

async fn run_session_loop<F>(
    session: &HttpSession,
    listener_shutdown: &mut watch::Receiver<bool>,
    connection: &mut Pin<Box<F>>,
) -> LoopOutcome
where
    F: std::future::Future<Output = Result<(), hyper::Error>>,
{
    loop {
        let reject_deadline = session.current_reject_deadline();
        tokio::select! {
            biased;
            changed = listener_shutdown.changed() => {
                let _ = changed;
                return LoopOutcome::Shutdown;
            }
            _ = sleep_until_optional(reject_deadline), if reject_deadline.is_some() => {
                return LoopOutcome::RejectTimedOut;
            }
            _ = session.reject_notify.notified(), if reject_deadline.is_none() => {}
            result = connection.as_mut() => return LoopOutcome::Finished(result),
        }
    }
}

async fn finalize_session_outcome<F>(
    outcome: LoopOutcome,
    mut connection: Pin<Box<F>>,
    session: &HttpSession,
    listener_shutdown: &mut watch::Receiver<bool>,
) -> io::Result<()>
where
    F: std::future::Future<Output = Result<(), hyper::Error>> + GracefulShutdownExt,
{
    let result = match outcome {
        LoopOutcome::Finished(result) => {
            drop(connection);
            result
        }
        LoopOutcome::Shutdown => {
            session.request_cancel();
            GracefulShutdownExt::graceful_shutdown(connection.as_mut());
            connection.await
        }
        LoopOutcome::RejectTimedOut => {
            // 写回 403 超时后直接丢弃 hyper 连接并关闭底层流，防止卡死客户端占住协程。
            drop(connection);
            return session.close_all().await;
        }
    };
    session.wait_for_tunnels(listener_shutdown).await;
    session.close_all().await?;
    if session.dropped_by_rule.load(Ordering::Acquire) {
        return Ok(());
    }
    result.map_err(|error| io::Error::other(format!("HTTP 前端连接失败：{error}")))
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

impl HttpSession {
    fn new(
        pipeline: CorePipeline,
        client_addr: SocketAddr,
        process: Option<ProcessInfo>,
        tls_config: Option<Arc<rustls::ClientConfig>>,
        reject_write_timeout: Duration,
    ) -> Self {
        let (cancel, _) = watch::channel(false);
        Self {
            pipeline,
            client_addr,
            process,
            cancel,
            cancellation: Arc::new(CancellationSignal::new()),
            request_gate: Arc::new(Semaphore::new(1)),
            tunnels: Arc::new(TunnelTracker {
                active: watch::channel(0).0,
            }),
            tls_config,
            reject_write_timeout,
            reject_deadline: Mutex::new(None),
            reject_notify: tokio::sync::Notify::new(),
            dropped_by_rule: AtomicBool::new(false),
            state: tokio::sync::Mutex::new(SessionState::default()),
        }
    }

    fn current_reject_deadline(&self) -> Option<Instant> {
        *self
            .reject_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn schedule_reject_timeout(&self) {
        let deadline = Instant::now() + self.reject_write_timeout;
        *self
            .reject_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(deadline);
        self.reject_notify.notify_waiters();
    }

    pub(super) fn request_cancel(&self) {
        self.cancel.send_replace(true);
        self.cancellation.cancel();
    }

    async fn route_for_target(&self, target: &OutboundTarget) -> RouteDecision {
        let (domain, dst_ip, dst_port, ip_family_hint) = match target {
            OutboundTarget::Domain { host, port } => (Some(host.clone()), None, *port, None),
            OutboundTarget::Ip(address) => (
                None,
                Some(address.ip()),
                address.port(),
                Some(if address.is_ipv4() { IpFamily::V4 } else { IpFamily::V6 }),
            ),
        };
        let request = RouteRequest {
            inbound: InboundKind::Http,
            protocol: FlowProtocol::Tcp,
            domain,
            dst_ip,
            dst_port,
            ip_family_hint,
            process_name: self.process.as_ref().map(|info| info.name.clone()),
            process_path: self.process.as_ref().and_then(|info| info.path.clone()),
            udp_payload: None,
        };
        self.pipeline.routing().route(&request).await
    }

    fn check_reject(
        &self,
        decision: &RouteDecision,
        permit: &mut Option<OwnedSemaphorePermit>,
    ) -> Option<Result<Response<SessionBody>, DropConnectionError>> {
        let outcome = RejectOutbound.classify(&decision.action)?;
        Some(match outcome {
            RejectOutcome::Rejected => {
                self.schedule_reject_timeout();
                Ok(local_response(StatusCode::FORBIDDEN, permit.take(), true))
            }
            RejectOutcome::Dropped => {
                self.dropped_by_rule.store(true, Ordering::Release);
                Err(DropConnectionError)
            }
        })
    }

    async fn handle(
        self: &Arc<Self>,
        mut request: Request<Incoming>,
    ) -> Result<Response<SessionBody>, DropConnectionError> {
        let mut cancel = self.cancel.subscribe();
        let permit = tokio::select! {
            permit = Arc::clone(&self.request_gate).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return Ok(local_response(StatusCode::BAD_GATEWAY, None, true)),
            },
            _ = cancel.changed() => return Ok(local_response(StatusCode::BAD_GATEWAY, None, true)),
        };
        let client_wants_close = header_has_token(request.headers(), header::CONNECTION, "close");
        let kind = match parse_request(&mut request) {
            Ok(kind) => kind,
            Err(status) => return Ok(local_response(status, Some(permit), true)),
        };
        let flow_id = crate::flow_log::next_flow_id();
        match kind {
            RequestKind::Connect { target } => {
                crate::flow_log::scope_flow_id(
                    flow_id,
                    Box::pin(self.handle_connect(flow_id, request, target, permit, cancel)),
                )
                .await
            }
            RequestKind::Forward(parsed) => {
                crate::flow_log::scope_flow_id(
                    flow_id,
                    Box::pin(self.handle_forward(
                        flow_id,
                        request,
                        parsed,
                        client_wants_close,
                        permit,
                        cancel,
                    )),
                )
                .await
            }
        }
    }

    async fn handle_connect(
        self: &Arc<Self>,
        flow_id: u64,
        mut request: Request<Incoming>,
        target: OutboundTarget,
        permit: OwnedSemaphorePermit,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Response<SessionBody>, DropConnectionError> {
        if !request.body().is_end_stream() {
            return Ok(local_response(StatusCode::BAD_REQUEST, Some(permit), true));
        }
        let mut permit = Some(permit);
        let decision = self.route_for_target(&target).await;
        let target_label = crate::flow_log::format_outbound_target(&target);
        crate::flow_log::log_route_hit(
            flow_id,
            "HTTP",
            "TCP",
            self.client_addr,
            &target_label,
            &decision,
        );
        if let Some(res) = self.check_reject(&decision, &mut permit) {
            return res;
        }
        let deadline = Instant::now() + ORIGIN_PREPARATION_BUDGET;
        let meta = self.build_connection_meta(&target, &decision);
        let outcome = match self
            .pipeline
            .connect_managed_tcp_for_replay(
                &decision,
                target.clone(),
                target_family_hint(&target),
                meta,
                deadline,
                &mut cancel,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                crate::flow_log::log_outbound_error(
                    Some(flow_id),
                    "HTTP CONNECT出站建连",
                    &target_label,
                    &error,
                    *cancel.borrow(),
                );
                return Ok(local_response(StatusCode::BAD_GATEWAY, permit.take(), true));
            }
        };
        self.spawn_tunnel(run_connect_tunnel(
            upgrade::on(&mut request),
            outcome.stream,
            outcome.direct_probe_deadline,
            outcome.replay_ctx,
            cancel,
        ))
        .await;
        Ok(local_response(StatusCode::OK, permit.take(), false))
    }

    async fn handle_forward(
        self: &Arc<Self>,
        flow_id: u64,
        mut request: Request<Incoming>,
        parsed: ParsedRequest,
        client_wants_close: bool,
        permit: OwnedSemaphorePermit,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Response<SessionBody>, DropConnectionError> {
        let mut permit = Some(permit);
        let decision = self.route_for_target(&parsed.target).await;
        let target_label = crate::flow_log::format_outbound_target(&parsed.target);
        crate::flow_log::log_route_hit(
            flow_id,
            "HTTP",
            "TCP",
            self.client_addr,
            &target_label,
            &decision,
        );
        if let Some(res) = self.check_reject(&decision, &mut permit) {
            return res;
        }
        let original_deadline = Instant::now() + ORIGIN_PREPARATION_BUDGET;
        let expects_continue = header_has_token(request.headers(), header::EXPECT, "100-continue")
            && !request.body().is_end_stream();
        let client_upgrade = parsed.is_upgrade.then(|| upgrade::on(&mut request));
        let (replay_parts, buffered_body, gate, upstream_request) = if expects_continue
            || parsed.is_upgrade
        {
            let (gate, req) = build_upstream_gate_request(request, expects_continue, &parsed);
            (None, None, Some(gate), req)
        } else {
            let (parts, incoming) = request.into_parts();
            let Some((buffered, body)) = collect_replayable_body(
                incoming,
                parsed.request_trailer_blocklist.clone(),
                crate::pipeline::FIRST_PACKET_BUFFER_LIMIT,
                &mut cancel,
            )
            .await
            else {
                return Ok(local_response(StatusCode::BAD_GATEWAY, permit.take(), true));
            };
            let replay_parts = buffered.as_ref().map(|_| parts.clone());
            (replay_parts, buffered, None, Request::from_parts(parts, body))
        };

        let (response, origin, final_before_body) = match self
            .execute_forward_attempt(
                &parsed,
                &decision,
                original_deadline,
                upstream_request,
                gate.as_ref(),
                expects_continue,
                &mut cancel,
            )
            .await
        {
            Ok(ok) => ok,
            Err(origin_err) => {
                if matches!(origin_err, OriginError::ProbeTimeout(_)) {
                    self.emit_http_timeout_event(&parsed);
                }
                let retryable_err = match origin_err {
                    OriginError::ProbeTimeout(_) => true,
                    OriginError::TrackerClosed(reason) => {
                        !matches!(reason, Some(crate::tracker::CloseReason::Manual))
                    }
                    _ => false,
                };
                let can_replay =
                    retryable_err && buffered_body.is_some() && replay_parts.is_some();
                if can_replay
                    && let Some(probe_target) = crate::probe::extract_probe_target(&parsed.target)
                    && self.pipeline.temp_probe_arc().has_temp_route(&probe_target)
                    && let Some(probe_group) = self.pipeline.temp_probe_arc().effective_probe_group()
                    && let (Some(parts), Some(bytes)) = (replay_parts, buffered_body)
                {
                    let proxy_decision =
                        crate::pipeline::build_temp_probe_decision(&decision, probe_group);
                    let replay_deadline =
                        crate::pipeline::compute_replay_deadline(original_deadline);
                    let replay_req = Request::from_parts(
                        parts,
                        ReplayableBody::Buffered {
                            data: (!bytes.is_empty()).then_some(bytes),
                        },
                    );
                    match self
                        .execute_forward_attempt(
                            &parsed,
                            &proxy_decision,
                            replay_deadline,
                            replay_req,
                            None,
                            false,
                            &mut cancel,
                        )
                        .await
                    {
                        Ok(ok) => ok,
                        Err(retry_err) => {
                            if !*cancel.borrow() {
                                self.pipeline.temp_probe_arc().on_dial_failed(&probe_target);
                            }
                            let io_err = retry_err.into_io_error();
                            crate::flow_log::log_io_error(
                                Some(flow_id),
                                "HTTP上游重放失败",
                                &target_label,
                                &io_err,
                                *cancel.borrow(),
                            );
                            return Ok(local_response(StatusCode::BAD_GATEWAY, permit.take(), true));
                        }
                    }
                } else {
                    let io_err = origin_err.into_io_error();
                    crate::flow_log::log_io_error(
                        Some(flow_id),
                        "HTTP上游请求失败",
                        &target_label,
                        &io_err,
                        *cancel.borrow(),
                    );
                    return Ok(local_response(StatusCode::BAD_GATEWAY, permit.take(), true));
                }
            }
        };

        if let Some(gate) = gate
            && final_before_body
        {
            gate.finish_without_body();
        }
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(client_upgrade) = client_upgrade
        {
            return Ok(self
                .handle_upgrade_response(response, client_upgrade, origin, permit, cancel)
                .await);
        }
        Ok(self
            .finalize_forward_response(response, origin, final_before_body, client_wants_close, permit)
            .await)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "单次 HTTP 转发尝试需携带解析结果、路由决策、截止时间、请求与取消信号"
    )]
    async fn execute_forward_attempt(
        &self,
        parsed: &ParsedRequest,
        decision: &RouteDecision,
        deadline: Instant,
        upstream_request: Request<ReplayableBody>,
        gate: Option<&Arc<GateControl>>,
        expects_continue: bool,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(Response<Incoming>, OriginConnection, bool), OriginError> {
        let (origin, _effective_deadline, direct_probe_deadline) = self
            .connect_origin(parsed, decision, self.tls_config.as_ref(), deadline, cancel)
            .await?;
        let (response, origin) = self
            .await_upstream_response(origin, upstream_request, direct_probe_deadline, cancel)
            .await?;
        let final_before_body = expects_continue && gate.is_some_and(|g| g.is_waiting());
        Ok((response, origin, final_before_body))
    }

    fn emit_http_timeout_event(&self, parsed: &ParsedRequest) {
        let Some(probe_target) = crate::probe::extract_probe_target(&parsed.target) else {
            return;
        };
        self.pipeline.probe().emit_event(crate::probe::ProbeEvent {
            target: probe_target,
            protocol: crate::probe::ProbeProtocol::Tcp,
            trigger: crate::probe::ProbeTrigger::TcpConnectTimeout,
            inbound: crate::routing::InboundKind::Http,
            flow_id: crate::flow_log::current_flow_id(),
            destination_port: parsed.target.port(),
            source_ip: self.client_addr.ip(),
            source_port: self.client_addr.port(),
        });
    }

    async fn await_upstream_response(
        &self,
        mut origin: OriginConnection,
        upstream_request: Request<ReplayableBody>,
        direct_probe_deadline: Option<Instant>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(Response<Incoming>, OriginConnection), OriginError> {
        let mut tracker_cancel = origin
            .guard
            .as_ref()
            .map(crate::tracker::ConnectionGuard::cancel_signal);
        let response_fut = send_request(&mut origin, upstream_request);
        let outcome = match direct_probe_deadline {
            Some(probe_deadline) => {
                tokio::select! {
                    biased;
                    _ = cancel.changed() => Err(OriginError::SessionCancelled),
                    _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
                        Err(OriginError::TrackerClosed(
                            origin.guard.as_ref().and_then(crate::tracker::ConnectionGuard::close_reason),
                        ))
                    }
                    res = tokio::time::timeout_at(probe_deadline, response_fut) => match res {
                        Ok(Ok(response)) => Ok(response),
                        Ok(Err(err)) => Err(OriginError::OtherIo(err)),
                        Err(_) => Err(OriginError::ProbeTimeout(io::Error::new(io::ErrorKind::TimedOut, "HTTP上游响应超时"))),
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = cancel.changed() => Err(OriginError::SessionCancelled),
                    _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {
                        Err(OriginError::TrackerClosed(
                            origin.guard.as_ref().and_then(crate::tracker::ConnectionGuard::close_reason),
                        ))
                    }
                    res = response_fut => res.map_err(OriginError::OtherIo),
                }
            }
        };
        match outcome {
            Ok(response) => Ok((response, origin)),
            Err(err) => {
                if matches!(
                    err,
                    OriginError::SessionCancelled | OriginError::TrackerClosed(_)
                ) {
                    let _ = origin.close_cancelled().await;
                } else {
                    let _ = origin.close().await;
                }
                Err(err)
            }
        }
    }

    async fn handle_upgrade_response(
        self: &Arc<Self>,
        mut response: Response<Incoming>,
        client_upgrade: OnUpgrade,
        mut origin: OriginConnection,
        mut permit: Option<OwnedSemaphorePermit>,
        cancel: watch::Receiver<bool>,
    ) -> Response<SessionBody> {
        let upstream_upgrade = upgrade::on(&mut response);
        let (mut parts, body) = response.into_parts();
        drop(body);
        sanitize_response_headers(&mut parts.headers, true);
        origin.sender.take();
        self.spawn_tunnel(run_http_upgrade(client_upgrade, upstream_upgrade, origin, cancel))
            .await;
        Response::from_parts(
            parts,
            SessionBody::empty(permit.take(), None, Some(Arc::clone(&self.cancellation))),
        )
    }

    async fn finalize_forward_response(
        &self,
        response: Response<Incoming>,
        origin: OriginConnection,
        final_before_body: bool,
        client_wants_close: bool,
        mut permit: Option<OwnedSemaphorePermit>,
    ) -> Response<SessionBody> {
        let (mut parts, response_body) = response.into_parts();
        let origin_wants_close = header_has_token(&parts.headers, header::CONNECTION, "close");
        let response_trailer_blocklist = sanitize_response_headers(&mut parts.headers, false);
        if final_before_body || client_wants_close || origin_wants_close {
            parts.headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.spawn_close_after_body(origin, receiver).await;
        let close_signal = Some(sender);
        Response::from_parts(
            parts,
            SessionBody::incoming(
                response_body,
                response_trailer_blocklist,
                permit.take(),
                close_signal,
                Some(Arc::clone(&self.cancellation)),
            ),
        )
    }

    pub(super) fn build_connection_meta(
        &self,
        target: &OutboundTarget,
        decision: &RouteDecision,
    ) -> ConnectionMeta {
        let (host, dst_ip, dst_port) = match target {
            OutboundTarget::Domain { host, port } => {
                (host.clone(), decision.resolved_ips.first().copied(), *port)
            }
            OutboundTarget::Ip(addr) => (addr.ip().to_string(), Some(addr.ip()), addr.port()),
        };
        ConnectionMeta {
            inbound_type: InboundType::Http,
            network: NetworkType::Tcp,
            host,
            destination_ip: dst_ip,
            destination_port: dst_port,
            source_ip: self.client_addr.ip(),
            source_port: self.client_addr.port(),
            process_name: self.process.as_ref().map(|info| info.name.clone()),
            process_path: self.process.as_ref().and_then(|info| info.path.clone()),
            rule_type: decision.rule_type.clone(),
            rule_payload: decision.rule_payload.clone(),
            outbound: decision.outbound.clone(),
        }
    }

    async fn close_all(&self) -> io::Result<()> {
        self.request_cancel();
        let mut tasks = {
            let mut state = self.state.lock().await;
            std::mem::take(&mut state.tasks)
        };
        let mut error = None;
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(task_error)) => {
                    error.get_or_insert(task_error);
                }
                Err(join_error) if join_error.is_cancelled() => {}
                Err(_) => {
                    error.get_or_insert_with(|| io::Error::other("HTTP 会话任务 join 失败"));
                }
            }
        }
        error.map_or(Ok(()), Err)
    }
}

fn build_upstream_gate_request(
    request: Request<Incoming>,
    expects_continue: bool,
    parsed: &ParsedRequest,
) -> (Arc<GateControl>, Request<ReplayableBody>) {
    let gate = Arc::new(GateControl::new(if expects_continue {
        GATE_WAITING
    } else {
        GATE_OPEN
    }));
    let (parts, incoming) = request.into_parts();
    let body = ReplayableBody::Gate(GateBody::new(
        incoming,
        Arc::clone(&gate),
        expects_continue,
        parsed.request_trailer_blocklist.clone(),
    ));
    let mut upstream_request = Request::from_parts(parts, body);
    if expects_continue {
        upstream_request.headers_mut().remove(header::CONTENT_LENGTH);
        let gate_ref = Arc::clone(&gate);
        hyper::ext::on_informational(&mut upstream_request, move |response| {
            if response.status() == StatusCode::CONTINUE {
                gate_ref.open();
            }
        });
    }
    (gate, upstream_request)
}

trait GracefulShutdownExt {
    fn graceful_shutdown(self: Pin<&mut Self>);
}

impl<I, S, E> GracefulShutdownExt for hyper::server::conn::http1::UpgradeableConnection<I, S>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    S: hyper::service::HttpService<Incoming, ResBody = SessionBody, Error = E> + 'static,
    E: Into<Box<dyn Error + Send + Sync>>,
{
    fn graceful_shutdown(self: Pin<&mut Self>) {
        hyper::server::conn::http1::UpgradeableConnection::graceful_shutdown(self);
    }
}

#[cfg(test)]
#[path = "session_test.rs"]
mod tests;
