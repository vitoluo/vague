use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use super::CorePipeline;
use super::connect::{
    apply_temp_probe_meta, build_temp_probe_decision, compute_replay_deadline,
    is_dial_probe_failure,
};
use super::managed::ManagedTcpStream;
use crate::outbound::OutboundTarget;
use crate::probe::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger};
use crate::routing::{InboundKind, IpFamily, RouteDecision};
use crate::tracker::ConnectionMeta;

/// 单流首包缓存与 HTTP 明文请求体完整重放上限（64 KiB）。
pub(crate) const FIRST_PACKET_BUFFER_LIMIT: usize = 64 * 1024;
const UPLINK_CHUNK_SIZE: usize = 8192;
const DOWNLINK_FIRST_CHUNK_SIZE: usize = 8192;

/// 将分类阶段已有字节按原序重放，然后继续读取原始流。
pub(crate) struct ReplayStream<S> {
    inner: S,
    buffered: Vec<u8>,
    offset: usize,
}

impl<S> ReplayStream<S> {
    pub(crate) fn new(inner: S, buffered: Vec<u8>) -> Self {
        Self {
            inner,
            buffered,
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReplayStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.buffered.len() && buffer.remaining() != 0 {
            let length = buffer
                .remaining()
                .min(this.buffered.len().saturating_sub(this.offset));
            if let Some(slice) = this.buffered.get(this.offset..this.offset + length) {
                buffer.put_slice(slice);
                this.offset += length;
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut this.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReplayStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

/// 单条直连 TCP 流触发 TTFB 同流重放所需上下文。
#[derive(Clone)]
pub(crate) struct TcpReplayContext {
    pub(crate) pipeline: CorePipeline,
    pub(crate) decision: RouteDecision,
    pub(crate) target: OutboundTarget,
    pub(crate) family_hint: Option<IpFamily>,
    pub(crate) meta: ConnectionMeta,
    pub(crate) inbound: InboundKind,
    pub(crate) original_deadline: Instant,
    pub(crate) probe_target: ProbeTarget,
}

/// TTFB 重放双向转发执行结果。
#[derive(Debug)]
pub(crate) struct TtfbRelayOutcome {
    pub(crate) replayed: bool,
    pub(crate) stopped: bool,
    pub(crate) io_error: Option<io::Error>,
}

enum WaitDecision {
    GotFirstDownlink(Vec<u8>),
    UpstreamClosedOrErr(Option<io::Error>),
    ProbeTimeout,
    ForceClosed,
    SessionStopped,
}

/// 带 `64 KiB` 首包缓冲与单次 `ProbeProxy` TTFB 同流重放的 TCP 双向转发引擎。
pub(crate) async fn relay_with_ttfb_replay<C>(
    mut client: C,
    mut direct: ManagedTcpStream,
    initial_prefix: Vec<u8>,
    probe_deadline: Instant,
    replay_ctx: TcpReplayContext,
    mut session_cancel: watch::Receiver<bool>,
) -> TtfbRelayOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffered = Vec::new();
    let mut overflowed = false;
    let mut client_eof = false;
    let mut sent_uplink = false;
    let mut force_close_rx = direct.cancel_signal();

    if !initial_prefix.is_empty() {
        if initial_prefix.len() > FIRST_PACKET_BUFFER_LIMIT {
            overflowed = true;
        } else {
            buffered.extend_from_slice(&initial_prefix);
        }
        sent_uplink = true;
        if let Some(outcome) = write_uplink_with_guards(
            &mut direct,
            &initial_prefix,
            probe_deadline,
            &mut force_close_rx,
            &mut session_cancel,
        )
        .await
        {
            return handle_wait_decision(
                outcome,
                client,
                direct,
                buffered,
                client_eof,
                overflowed,
                &replay_ctx,
                &mut session_cancel,
            )
            .await;
        }
    }

    let decision = wait_for_first_downlink(
        &mut client,
        &mut direct,
        &mut buffered,
        &mut client_eof,
        &mut sent_uplink,
        &mut overflowed,
        probe_deadline,
        &mut force_close_rx,
        &mut session_cancel,
    )
    .await;

    handle_wait_decision(
        decision,
        client,
        direct,
        buffered,
        client_eof,
        overflowed,
        &replay_ctx,
        &mut session_cancel,
    )
    .await
}

async fn write_uplink_with_guards(
    direct: &mut ManagedTcpStream,
    data: &[u8],
    probe_deadline: Instant,
    force_close_rx: &mut watch::Receiver<bool>,
    session_cancel: &mut watch::Receiver<bool>,
) -> Option<WaitDecision> {
    if *session_cancel.borrow() {
        return Some(WaitDecision::SessionStopped);
    }
    if *force_close_rx.borrow() || direct.is_cancelled() {
        return Some(WaitDecision::ForceClosed);
    }
    let write_fut = direct.write_all(data);
    tokio::pin!(write_fut);
    tokio::select! {
        biased;
        changed = session_cancel.changed() => {
            let _ = changed;
            Some(WaitDecision::SessionStopped)
        }
        changed = force_close_rx.changed() => {
            let _ = changed;
            Some(WaitDecision::ForceClosed)
        }
        _ = sleep_until(probe_deadline) => Some(WaitDecision::ProbeTimeout),
        res = &mut write_fut => match res {
            Ok(()) => None,
            Err(err) => Some(WaitDecision::UpstreamClosedOrErr(Some(err))),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "等待循环需同时维护客户端半关闭、首包缓冲、探测截止时间与双路取消信号"
)]
async fn wait_for_first_downlink<C>(
    client: &mut C,
    direct: &mut ManagedTcpStream,
    buffered: &mut Vec<u8>,
    client_eof: &mut bool,
    sent_uplink: &mut bool,
    overflowed: &mut bool,
    probe_deadline: Instant,
    force_close_rx: &mut watch::Receiver<bool>,
    session_cancel: &mut watch::Receiver<bool>,
) -> WaitDecision
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut up_buf = vec![0_u8; UPLINK_CHUNK_SIZE];
    let mut down_buf = vec![0_u8; DOWNLINK_FIRST_CHUNK_SIZE];

    loop {
        if *session_cancel.borrow() {
            return WaitDecision::SessionStopped;
        }
        if *force_close_rx.borrow() || direct.is_cancelled() {
            return WaitDecision::ForceClosed;
        }
        tokio::select! {
            biased;
            changed = session_cancel.changed() => {
                let _ = changed;
                return WaitDecision::SessionStopped;
            }
            changed = force_close_rx.changed() => {
                let _ = changed;
                return WaitDecision::ForceClosed;
            }
            _ = sleep_until(probe_deadline), if *sent_uplink => {
                return WaitDecision::ProbeTimeout;
            }
            read_down = direct.read(&mut down_buf) => match read_down {
                Ok(0) => return WaitDecision::UpstreamClosedOrErr(None),
                Ok(n) => {
                    let bytes = down_buf.get(..n).unwrap_or_default().to_vec();
                    return WaitDecision::GotFirstDownlink(bytes);
                }
                Err(err) => return WaitDecision::UpstreamClosedOrErr(Some(err)),
            },
            read_up = client.read(&mut up_buf), if !*client_eof => match read_up {
                Ok(0) | Err(_) => {
                    *client_eof = true;
                    let _ = direct.shutdown().await;
                }
                Ok(n) => {
                    *sent_uplink = true;
                    let chunk = up_buf.get(..n).unwrap_or_default();
                    if !*overflowed {
                        if buffered.len().saturating_add(n) > FIRST_PACKET_BUFFER_LIMIT {
                            *overflowed = true;
                            buffered.clear();
                        } else {
                            buffered.extend_from_slice(chunk);
                        }
                    }
                    if let Some(decision) = write_uplink_with_guards(
                        direct,
                        chunk,
                        probe_deadline,
                        force_close_rx,
                        session_cancel,
                    ).await {
                        return decision;
                    }
                }
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "终态处理需按等待结果决定回写直通、取消或单次重放"
)]
async fn handle_wait_decision<C>(
    decision: WaitDecision,
    mut client: C,
    mut direct: ManagedTcpStream,
    buffered: Vec<u8>,
    client_eof: bool,
    overflowed: bool,
    replay_ctx: &TcpReplayContext,
    session_cancel: &mut watch::Receiver<bool>,
) -> TtfbRelayOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    match decision {
        WaitDecision::GotFirstDownlink(first_bytes) => {
            if let Err(err) = client.write_all(&first_bytes).await {
                let _ = direct.close_now();
                return TtfbRelayOutcome {
                    replayed: false,
                    stopped: false,
                    io_error: Some(err),
                };
            }
            let io_error = relay_bidirectional_with_cancel(&mut client, &mut direct, session_cancel).await;
            let stopped = *session_cancel.borrow();
            let _ = direct.close_now();
            TtfbRelayOutcome {
                replayed: false,
                stopped,
                io_error,
            }
        }
        WaitDecision::SessionStopped => {
            let _ = direct.close_now();
            TtfbRelayOutcome {
                replayed: false,
                stopped: true,
                io_error: None,
            }
        }
        WaitDecision::UpstreamClosedOrErr(err) => {
            let _ = direct.close_now();
            TtfbRelayOutcome {
                replayed: false,
                stopped: false,
                io_error: err,
            }
        }
        WaitDecision::ProbeTimeout => {
            let _ = direct.close_now();
            emit_ttfb_timeout_event(replay_ctx);
            if !overflowed && replay_ctx.pipeline.temp_probe_arc().has_temp_route(&replay_ctx.probe_target) {
                return replay_via_temp_probe(
                    client,
                    buffered,
                    client_eof,
                    replay_ctx,
                    session_cancel,
                )
                .await;
            }
            TtfbRelayOutcome {
                replayed: false,
                stopped: false,
                io_error: Some(io::Error::new(io::ErrorKind::TimedOut, "直连首字节超时")),
            }
        }
        WaitDecision::ForceClosed => {
            let manual_close = matches!(
                direct.close_reason(),
                Some(crate::tracker::CloseReason::Manual)
            );
            let _ = direct.close_now();
            if !manual_close
                && !*session_cancel.borrow()
                && !overflowed
                && replay_ctx.pipeline.temp_probe_arc().has_temp_route(&replay_ctx.probe_target)
            {
                return replay_via_temp_probe(
                    client,
                    buffered,
                    client_eof,
                    replay_ctx,
                    session_cancel,
                )
                .await;
            }
            TtfbRelayOutcome {
                replayed: false,
                stopped: true,
                io_error: None,
            }
        }
    }
}

fn emit_ttfb_timeout_event(ctx: &TcpReplayContext) {
    ctx.pipeline.probe().emit_event(ProbeEvent {
        target: ctx.probe_target.clone(),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectTimeout,
        inbound: ctx.inbound,
        flow_id: crate::flow_log::current_flow_id(),
        destination_port: ctx.target.port(),
        source_ip: ctx.meta.source_ip,
        source_port: ctx.meta.source_port,
    });
}

async fn replay_via_temp_probe<C>(
    mut client: C,
    buffered: Vec<u8>,
    client_eof: bool,
    ctx: &TcpReplayContext,
    session_cancel: &mut watch::Receiver<bool>,
) -> TtfbRelayOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let temp_probe = ctx.pipeline.temp_probe_arc();
    let Some(probe_group) = temp_probe.effective_probe_group() else {
        return TtfbRelayOutcome {
            replayed: true,
            stopped: false,
            io_error: Some(io::Error::new(
                io::ErrorKind::NotConnected,
                "临时探测代理组不可用",
            )),
        };
    };
    let proxy_decision = build_temp_probe_decision(&ctx.decision, probe_group);
    let mut proxy_meta = ctx.meta.clone();
    apply_temp_probe_meta(&mut proxy_meta, &proxy_decision);
    let replay_deadline = compute_replay_deadline(ctx.original_deadline);

    let stream = match ctx
        .pipeline
        .connect_tcp(
            &proxy_decision.action,
            ctx.target.clone(),
            &proxy_decision.resolved_ips,
            ctx.family_hint,
            replay_deadline,
            session_cancel,
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => {
            if is_dial_probe_failure(&err, *session_cancel.borrow()) {
                temp_probe.on_dial_failed(&ctx.probe_target);
            }
            return TtfbRelayOutcome {
                replayed: true,
                stopped: *session_cancel.borrow(),
                io_error: Some(io::Error::other(err.to_string())),
            };
        }
    };

    let mut proxy = ctx
        .pipeline
        .attach_verified_tcp(stream, &proxy_decision, &ctx.target, proxy_meta, false);
    if !buffered.is_empty()
        && let Err(err) = proxy.write_all(&buffered).await
    {
        let _ = proxy.close_now();
        return TtfbRelayOutcome {
            replayed: true,
            stopped: false,
            io_error: Some(err),
        };
    }
    if client_eof {
        let _ = proxy.shutdown().await;
    }
    let io_error = relay_bidirectional_with_cancel(&mut client, &mut proxy, session_cancel).await;
    let stopped = *session_cancel.borrow();
    let _ = proxy.close_now();
    TtfbRelayOutcome {
        replayed: true,
        stopped,
        io_error,
    }
}

async fn relay_bidirectional_with_cancel<C>(
    client: &mut C,
    upstream: &mut ManagedTcpStream,
    session_cancel: &mut watch::Receiver<bool>,
) -> Option<io::Error>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut force_close_rx = upstream.cancel_signal();
    tokio::select! {
        biased;
        _ = session_cancel.changed() => None,
        _ = force_close_rx.changed() => None,
        res = copy_bidirectional(client, upstream) => res.err(),
    }
}

#[cfg(test)]
#[path = "replay_test.rs"]
mod tests;
