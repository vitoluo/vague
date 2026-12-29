use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::replay::TcpReplayContext;
use super::{CorePipeline, ManagedTcpStream};
use crate::outbound::{
    DirectConnectError, DirectOutbound, OutboundError, OutboundTarget, OutboundTcpStream,
    OutboundUdpSession, SsOutbound,
};
use crate::probe::verify_io::ProxyVerifyGuard;
use crate::probe::{
    FlowTrafficCounter, LowSpeedRegistration, ProbeDetector, ProbeEvent, ProbeProtocol,
    ProbeTarget, ProbeTrigger, ProxyVerifyHandle, ProxyVerifyIo, extract_probe_target,
};
use crate::routing::{
    FlowProtocol, InboundKind, IpFamily, MatchSource, RouteAction, RouteDecision, RouteRequest,
    TrackPolicy,
};
use crate::ss::tcp::TcpCloseHandle;
use crate::tracker::{CloseCallback, ConnectionMeta, InboundType, NetworkType, TrackedIo};

/// 单流重放最小独立预算（5 秒），避免直连超时耗尽总预算导致无法完成重放。
pub(crate) const REPLAY_MIN_BUDGET: Duration = Duration::from_secs(5);

/// 计算单流重放截止时间：`原 deadline.max(now + 5s)`。
pub(crate) fn compute_replay_deadline(original: Instant) -> Instant {
    original.max(Instant::now() + REPLAY_MIN_BUDGET)
}

/// 基于原始直连决策构建临时探测代理决策。
pub(crate) fn build_temp_probe_decision(original: &RouteDecision, probe_group: String) -> RouteDecision {
    RouteDecision {
        action: RouteAction::Proxy(probe_group.clone()),
        source: MatchSource::TempProbe,
        rule_type: "TEMP-PROBE".to_owned(),
        rule_payload: String::new(),
        outbound: probe_group,
        resolved_ips: original.resolved_ips.clone(),
        track_policy: original.track_policy,
    }
}

/// 同步更新连接元数据为临时探测代理归属，防止并发 `close_direct_hook` 误杀。
pub(crate) fn apply_temp_probe_meta(meta: &mut ConnectionMeta, decision: &RouteDecision) {
    meta.outbound = decision.outbound.clone();
    meta.rule_type = decision.rule_type.clone();
    meta.rule_payload = decision.rule_payload.clone();
}

/// `connect_managed_tcp_for_replay` 的返回结果，透传有效截止时间与可选 TTFB 重放上下文。
pub(crate) struct ManagedTcpOutcome {
    pub(crate) stream: ManagedTcpStream,
    #[allow(dead_code, reason = "供 HTTP 明文等后续路径复用有效截止时间")]
    pub(crate) effective_deadline: Instant,
    pub(crate) direct_probe_deadline: Option<Instant>,
    pub(crate) replay_ctx: Option<TcpReplayContext>,
}

struct InternalTargetParts {
    domain: Option<String>,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    family_hint: Option<IpFamily>,
    host: String,
}

impl CorePipeline {
    fn active_ss_outbound(&self) -> Result<Arc<SsOutbound>, OutboundError> {
        self.ss_outbound()
            .filter(|outbound| !outbound.is_stopped())
            .ok_or_else(|| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "代理核心不可用",
                ))
            })
    }

    /// 按路由动作建立 TCP 出站流；直连随 `ActiveRouteTable` 动态切接口，代理保留原始域名。
    pub async fn connect_tcp(
        &self,
        action: &RouteAction,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<OutboundTcpStream, OutboundError> {
        match action {
            RouteAction::Direct => DirectOutbound::dynamic(
                self.inner.active_routes.clone(),
                Arc::clone(&self.inner.domain_resolver),
            )
            .with_ip_context(
                Arc::clone(&self.inner.fake_ips),
                Arc::clone(&self.inner.ip_runtime),
            )
            .connect_tcp_with_deadline_and_cancel(target, resolved_ips, family_hint, deadline, cancel)
            .await
            .map(OutboundTcpStream::Direct)
            .map_err(OutboundError::Io),
            RouteAction::Proxy(target_name) => {
                let ss = self.active_ss_outbound()?;
                ss.connect_tcp_with_deadline_and_cancel(target_name, target, deadline, cancel)
                    .await
                    .map(OutboundTcpStream::Ss)
            }
            RouteAction::Reject => Err(OutboundError::Rejected),
            RouteAction::RejectDrop => Err(OutboundError::Dropped),
        }
    }

    /// 按路由动作打开 UDP 出站会话。
    pub async fn open_udp(
        &self,
        action: &RouteAction,
    ) -> Result<OutboundUdpSession, OutboundError> {
        match action {
            RouteAction::Direct => Ok(OutboundUdpSession::Direct(
                DirectOutbound::dynamic(
                    self.inner.active_routes.clone(),
                    Arc::clone(&self.inner.domain_resolver),
                )
                .with_ip_context(
                    Arc::clone(&self.inner.fake_ips),
                    Arc::clone(&self.inner.ip_runtime),
                )
                .open_udp(),
            )),
            RouteAction::Proxy(target_name) => {
                let ss = self.active_ss_outbound()?;
                ss.open_udp(target_name).await.map(OutboundUdpSession::Ss)
            }
            RouteAction::Reject => Err(OutboundError::Rejected),
            RouteAction::RejectDrop => Err(OutboundError::Dropped),
        }
    }

    /// 为已建立的 TCP 出站流按 `TrackPolicy` 条件挂载旁路连接追踪与强制关闭联动。
    pub(crate) fn attach_tcp_tracking(
        &self,
        stream: OutboundTcpStream,
        track_policy: TrackPolicy,
        meta: ConnectionMeta,
    ) -> ManagedTcpStream {
        self.attach_tcp_inner(stream, track_policy, meta, None, None)
    }

    /// 为已建立的 TCP 出站流挂载旁路追踪，并在命中 `TempProbe` 时附加代理验证守卫。
    pub(crate) fn attach_verified_tcp(
        &self,
        stream: OutboundTcpStream,
        decision: &RouteDecision,
        target: &OutboundTarget,
        meta: ConnectionMeta,
        has_early_downlink: bool,
    ) -> ManagedTcpStream {
        let verify_ctx = (decision.source == MatchSource::TempProbe)
            .then(|| extract_probe_target(target))
            .flatten()
            .map(|probe_target| (probe_target, has_early_downlink));
        let flow_counter = verify_ctx.as_ref().map(|_| FlowTrafficCounter::new());
        self.attach_tcp_inner(stream, decision.track_policy, meta, verify_ctx, flow_counter)
    }

    fn attach_tcp_inner(
        &self,
        stream: OutboundTcpStream,
        track_policy: TrackPolicy,
        mut meta: ConnectionMeta,
        verify_ctx: Option<(ProbeTarget, bool)>,
        flow_counter: Option<FlowTrafficCounter>,
    ) -> ManagedTcpStream {
        if track_policy == TrackPolicy::Untracked {
            let ss_close_handle = match &stream {
                OutboundTcpStream::Direct(_) => None,
                OutboundTcpStream::Ss(conn) => Some(conn.close_handle()),
            };
            let (force_close_tx, force_close_rx) = watch::channel(false);
            let handle_pair = verify_ctx.as_ref().map(|_| ProxyVerifyHandle::new_shared());
            let (verify_io, probe_verify) =
                self.build_verify_io(stream, verify_ctx, handle_pair, flow_counter);
            return ManagedTcpStream::from_parts(
                super::ManagedOutboundIo::Untracked(verify_io),
                None,
                force_close_tx,
                force_close_rx,
                ss_close_handle,
                probe_verify,
            );
        }
        enrich_direct_tcp_meta(&stream, &mut meta);
        let ss_close_handle = match &stream {
            OutboundTcpStream::Direct(_) => None,
            OutboundTcpStream::Ss(conn) => Some(conn.close_handle()),
        };
        let (force_close_tx, force_close_rx) = watch::channel(false);
        let handle_pair = verify_ctx.as_ref().map(|_| ProxyVerifyHandle::new_shared());
        let close_cb = build_tracker_close_callback(
            handle_pair.as_ref().map(|(handle, _)| handle.clone()),
            force_close_tx.clone(),
            ss_close_handle.clone(),
        );
        let guard = self.inner.tracker.register(meta, Some(close_cb));
        let (verify_io, probe_verify) =
            self.build_verify_io(stream, verify_ctx, handle_pair, flow_counter);
        let io = super::ManagedOutboundIo::Tracked(TrackedIo::new(verify_io, guard.counter()));
        ManagedTcpStream::from_parts(
            io,
            Some(guard),
            force_close_tx,
            force_close_rx,
            ss_close_handle,
            probe_verify,
        )
    }

    fn build_verify_io(
        &self,
        stream: OutboundTcpStream,
        verify_ctx: Option<(ProbeTarget, bool)>,
        handle_pair: Option<(ProxyVerifyHandle, Arc<AtomicBool>)>,
        flow_counter: Option<FlowTrafficCounter>,
    ) -> (ProxyVerifyIo<OutboundTcpStream>, Option<ProxyVerifyHandle>) {
        if let Some((probe_target, has_early_downlink)) = verify_ctx
            && let Some((verify_handle, disarmed_flag)) = handle_pair
            && let Some(token) = self
                .inner
                .temp_probe
                .begin_proxy_conn(&probe_target, flow_counter.clone())
        {
            let mut verify_guard = ProxyVerifyGuard::with_flag(
                Arc::clone(&self.inner.temp_probe),
                token,
                disarmed_flag,
            );
            if has_early_downlink {
                verify_guard.on_downlink();
            }
            let io = match flow_counter {
                Some(counter) => ProxyVerifyIo::with_guard_and_counter(stream, verify_guard, counter),
                None => ProxyVerifyIo::with_guard(stream, verify_guard),
            };
            return (io, Some(verify_handle));
        }
        let io = match flow_counter {
            Some(counter) => ProxyVerifyIo::new_with_counter(stream, counter),
            None => ProxyVerifyIo::new_untracked(stream),
        };
        (io, None)
    }

    /// 统一 TCP 出站建连与旁路追踪门面：执行出站建连后按 `decision.track_policy` 条件包裹追踪。
    pub async fn connect_managed_tcp(
        &self,
        decision: &RouteDecision,
        target: OutboundTarget,
        family_hint: Option<IpFamily>,
        meta: ConnectionMeta,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<ManagedTcpStream, OutboundError> {
        self.connect_managed_tcp_for_replay(decision, target, family_hint, meta, deadline, cancel)
            .await
            .map(|outcome| outcome.stream)
    }

    /// 带同流重放上下文的 TCP 出站建连入口：建连失败/超时原地切 `ProbeProxy`，成功则透传 `direct_probe_deadline`。
    pub(crate) async fn connect_managed_tcp_for_replay(
        &self,
        decision: &RouteDecision,
        target: OutboundTarget,
        family_hint: Option<IpFamily>,
        mut meta: ConnectionMeta,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<ManagedTcpOutcome, OutboundError> {
        let eligible = self.is_tcp_probe_eligible(decision, &target, &meta);
        let is_temp_probe =
            decision.source == MatchSource::TempProbe && matches!(decision.action, RouteAction::Proxy(_));
        let (stream, effective_decision, effective_deadline, direct_probe_deadline, replayed) = self
            .connect_raw_tcp_for_managed(
                decision,
                &target,
                family_hint,
                &meta,
                deadline,
                cancel,
                eligible,
                is_temp_probe,
            )
            .await?;
        if is_temp_probe || replayed {
            apply_temp_probe_meta(&mut meta, &effective_decision);
            let managed =
                self.attach_verified_tcp(stream, &effective_decision, &target, meta, false);
            return Ok(ManagedTcpOutcome {
                stream: managed,
                effective_deadline,
                direct_probe_deadline: None,
                replay_ctx: None,
            });
        }
        let register_low_speed = eligible && matches!(decision.action, RouteAction::Direct);
        let flow_counter = register_low_speed.then(FlowTrafficCounter::new);
        let managed = self.attach_tcp_inner(
            stream,
            decision.track_policy,
            meta.clone(),
            None,
            flow_counter.clone(),
        );
        if let Some(counter) = flow_counter {
            self.register_tcp_low_speed(counter, &target, &meta);
        }
        let replay_ctx = direct_probe_deadline
            .and_then(|_| extract_probe_target(&target))
            .map(|probe_target| TcpReplayContext {
                pipeline: self.clone(),
                decision: decision.clone(),
                target,
                family_hint,
                inbound: inbound_kind_from_type(meta.inbound_type),
                meta,
                original_deadline: deadline,
                probe_target,
            });
        Ok(ManagedTcpOutcome {
            stream: managed,
            effective_deadline,
            direct_probe_deadline,
            replay_ctx,
        })
    }

    fn is_tcp_probe_eligible(
        &self,
        decision: &RouteDecision,
        target: &OutboundTarget,
        meta: &ConnectionMeta,
    ) -> bool {
        let inbound = inbound_kind_from_type(meta.inbound_type);
        if !self
            .inner
            .probe
            .is_eligible(self.inner.routing.mode(), inbound, decision)
        {
            return false;
        }
        if let Some(t) = extract_probe_target(target) {
            let input = crate::probe::detector::build_match_input(
                &t,
                meta.destination_ip,
                meta.process_name.as_deref(),
                meta.process_path.as_deref(),
            );
            if self.inner.probe.is_skipped_input(&t, &input) {
                let inbound_str = match inbound {
                    InboundKind::Http => "HTTP",
                    InboundKind::Tun => "TUN",
                    InboundKind::Internal => "INTERNAL",
                };
                crate::flow_log::log_probe_skip(
                    crate::flow_log::current_flow_id(),
                    inbound_str,
                    "TCP",
                    &t,
                );
                return false;
            }
        }
        true
    }

    #[expect(
    clippy::too_many_arguments,
    reason = "出站连接管线需显式接收目标、解析结果、协议族、超时、取消与追踪上下文"
)]
    async fn connect_raw_tcp_for_managed(
        &self,
        decision: &RouteDecision,
        target: &OutboundTarget,
        family_hint: Option<IpFamily>,
        meta: &ConnectionMeta,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
        eligible: bool,
        is_temp_probe: bool,
    ) -> Result<(OutboundTcpStream, RouteDecision, Instant, Option<Instant>, bool), OutboundError> {
        if eligible && matches!(decision.action, RouteAction::Direct) {
            return self
                .connect_direct_tcp_with_probe(decision, target, family_hint, meta, deadline, cancel)
                .await;
        }
        match self
            .connect_tcp(
                &decision.action,
                target.clone(),
                &decision.resolved_ips,
                family_hint,
                deadline,
                cancel,
            )
            .await
        {
            Ok(stream) => Ok((stream, decision.clone(), deadline, None, false)),
            Err(err) => {
                if is_temp_probe
                    && is_dial_probe_failure(&err, *cancel.borrow())
                    && let Some(probe_target) = extract_probe_target(target)
                {
                    self.inner.temp_probe.on_dial_failed(&probe_target);
                }
                Err(err)
            }
        }
    }

    async fn connect_direct_tcp_with_probe(
        &self,
        decision: &RouteDecision,
        target: &OutboundTarget,
        family_hint: Option<IpFamily>,
        meta: &ConnectionMeta,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(OutboundTcpStream, RouteDecision, Instant, Option<Instant>, bool), OutboundError> {
        let connect_timeout =
            Duration::from_secs(u64::from(self.inner.probe.config().connect_timeout_seconds));
        let direct = DirectOutbound::dynamic(
            self.inner.active_routes.clone(),
            Arc::clone(&self.inner.domain_resolver),
        )
        .with_ip_context(
            Arc::clone(&self.inner.fake_ips),
            Arc::clone(&self.inner.ip_runtime),
        );
        match direct
            .connect_tcp_detailed_with_deadline(
                target.clone(),
                &decision.resolved_ips,
                family_hint,
                deadline,
                Some(connect_timeout),
                cancel,
            )
            .await
        {
            Ok((stream, dial_deadline)) => Ok((
                OutboundTcpStream::Direct(stream),
                decision.clone(),
                deadline,
                Some(dial_deadline),
                false,
            )),
            Err(err) => {
                emit_tcp_connect_probe_if_applicable(&self.inner.probe, &err, target, meta);
                if !matches!(err, DirectConnectError::Cancelled(_))
                    && let Some(probe_target) = extract_probe_target(target)
                    && self.inner.temp_probe.has_temp_route(&probe_target)
                    && let Some(probe_group) = self.inner.temp_probe.effective_probe_group()
                {
                    let proxy_decision = build_temp_probe_decision(decision, probe_group);
                    let replay_deadline = compute_replay_deadline(deadline);
                    return match self
                        .connect_tcp(
                            &proxy_decision.action,
                            target.clone(),
                            &proxy_decision.resolved_ips,
                            family_hint,
                            replay_deadline,
                            cancel,
                        )
                        .await
                    {
                        Ok(stream) => {
                            Ok((stream, proxy_decision, replay_deadline, None, true))
                        }
                        Err(proxy_err) => {
                            if is_dial_probe_failure(&proxy_err, *cancel.borrow()) {
                                self.inner.temp_probe.on_dial_failed(&probe_target);
                            }
                            Err(proxy_err)
                        }
                    };
                }
                Err(OutboundError::DirectConnect(err))
            }
        }
    }

    fn register_tcp_low_speed(
        &self,
        counter: FlowTrafficCounter,
        target: &OutboundTarget,
        meta: &ConnectionMeta,
    ) {
        let Some(probe_target) = extract_probe_target(target) else {
            return;
        };
        self.inner.probe.register_low_speed(
            LowSpeedRegistration {
                target: probe_target,
                protocol: ProbeProtocol::Tcp,
                inbound: inbound_kind_from_type(meta.inbound_type),
                flow_id: crate::flow_log::current_flow_id(),
                source_ip: meta.source_ip,
                source_port: meta.source_port,
                destination_port: target.port(),
                dst_ip: meta.destination_ip,
                process_name: meta.process_name.clone(),
                process_path: meta.process_path.clone(),
            },
            counter,
        );
    }

    /// 供 core 内部发起外部 TCP 连接使用：经 `InboundKind::Internal` 路由并走统一受管出站门面。
    pub async fn connect_internal_tcp(
        &self,
        target: OutboundTarget,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<ManagedTcpStream, OutboundError> {
        let parts = decompose_internal_target(&target);
        let request = RouteRequest {
            inbound: InboundKind::Internal,
            protocol: FlowProtocol::Tcp,
            domain: parts.domain,
            dst_ip: parts.dst_ip,
            dst_port: parts.dst_port,
            ip_family_hint: parts.family_hint,
            process_name: None,
            process_path: None,
            udp_payload: None,
        };
        let decision = self.inner.routing.route(&request).await;
        let meta = build_internal_meta(&parts.host, parts.dst_ip, parts.dst_port, &decision);
        self.connect_managed_tcp(&decision, target, parts.family_hint, meta, deadline, cancel)
            .await
    }
}

fn decompose_internal_target(target: &OutboundTarget) -> InternalTargetParts {
    match target {
        OutboundTarget::Domain { host, port } => InternalTargetParts {
            domain: Some(host.clone()),
            dst_ip: None,
            dst_port: *port,
            family_hint: None,
            host: host.clone(),
        },
        OutboundTarget::Ip(address) => InternalTargetParts {
            domain: None,
            dst_ip: Some(address.ip()),
            dst_port: address.port(),
            family_hint: Some(if address.is_ipv4() {
                IpFamily::V4
            } else {
                IpFamily::V6
            }),
            host: address.ip().to_string(),
        },
    }
}

fn build_internal_meta(
    host: &str,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    decision: &RouteDecision,
) -> ConnectionMeta {
    ConnectionMeta {
        inbound_type: InboundType::Internal,
        network: NetworkType::Tcp,
        host: host.to_owned(),
        destination_ip: dst_ip.or_else(|| decision.resolved_ips.first().copied()),
        destination_port: dst_port,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 0,
        process_name: None,
        process_path: None,
        rule_type: decision.rule_type.clone(),
        rule_payload: decision.rule_payload.clone(),
        outbound: decision.outbound.clone(),
    }
}

fn build_tracker_close_callback(
    cb_verify: Option<ProxyVerifyHandle>,
    cb_force_tx: watch::Sender<bool>,
    cb_ss_handle: Option<TcpCloseHandle>,
) -> CloseCallback {
    Arc::new(move || {
        if let Some(handle) = &cb_verify {
            handle.disarm();
        }
        cb_force_tx.send_replace(true);
        if let Some(handle) = &cb_ss_handle {
            handle.close();
        }
    })
}

fn inbound_kind_from_type(inbound: InboundType) -> InboundKind {
    match inbound {
        InboundType::Http => InboundKind::Http,
        InboundType::Tun => InboundKind::Tun,
        InboundType::Internal => InboundKind::Internal,
    }
}

fn emit_tcp_connect_probe_if_applicable(
    probe: &ProbeDetector,
    err: &DirectConnectError,
    target: &OutboundTarget,
    meta: &ConnectionMeta,
) {
    let trigger = match err {
        DirectConnectError::ConnectFailed(_) => ProbeTrigger::TcpConnectFailed,
        DirectConnectError::ConnectTimeout(_) => ProbeTrigger::TcpConnectTimeout,
        DirectConnectError::DnsFailed(_)
        | DirectConnectError::InvalidOrLocal(_)
        | DirectConnectError::Cancelled(_) => return,
    };
    let Some(probe_target) = extract_probe_target(target) else {
        return;
    };
    probe.emit_event(ProbeEvent {
        target: probe_target,
        protocol: ProbeProtocol::Tcp,
        trigger,
        inbound: inbound_kind_from_type(meta.inbound_type),
        flow_id: crate::flow_log::current_flow_id(),
        destination_port: target.port(),
        source_ip: meta.source_ip,
        source_port: meta.source_port,
    });
}

/// 判定出站拨号错误是否应计入临时代理验证失败（排除外部取消、过渡期未知组名与核心停机）。
pub(crate) fn is_dial_probe_failure(err: &OutboundError, cancelled: bool) -> bool {
    !cancelled
        && !matches!(err, OutboundError::UnknownProxyTarget(_))
        && !matches!(err, OutboundError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted)
}

fn enrich_direct_tcp_meta(stream: &OutboundTcpStream, meta: &mut ConnectionMeta) {
    if let OutboundTcpStream::Direct(tcp) = stream {
        if meta.destination_ip.is_none() {
            meta.destination_ip = tcp.peer_addr().ok().map(|addr| addr.ip());
        }
        if meta.inbound_type == InboundType::Internal
            && let Ok(local) = tcp.local_addr()
        {
            meta.source_ip = local.ip();
            meta.source_port = local.port();
        }
    }
}

#[cfg(test)]
#[path = "connect_test.rs"]
mod tests;
