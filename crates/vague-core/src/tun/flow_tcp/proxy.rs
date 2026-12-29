use std::{future::Future, io, pin::Pin};

use tokio::io::{AsyncRead, AsyncReadExt};

use super::direct::relay_tcp;
use super::tcp_io::CountedIo;
use super::{
    CountedClient, EARLY_SERVER_READ_SIZE, TcpCloseReason, TcpFlowOperations, TcpFlowPath,
    TcpFlowReport, serve_dns_session,
};
use crate::{
    dns::{TcpDnsClassifier, TcpDnsProbe},
    inbound::tun::TunFlowDecision,
    outbound::{OutboundError, OutboundTcpStream},
    pipeline::is_dial_probe_failure,
    probe::extract_probe_target,
    routing::MatchSource,
    tun_flow::TunSessionContext,
};

enum ProxyAction<S> {
    Stopped,
    Classified(io::Result<TcpDnsProbe>),
    Prepared(Result<S, OutboundError>),
    UpstreamRead(io::Result<usize>),
}

pub(super) enum ProxyClassification<S> {
    Stopped,
    Failed(io::Error),
    Dns(TcpDnsClassifier),
    Plain(PlainClassification<S>),
}

pub(super) struct PlainClassification<S> {
    pub(super) classifier: TcpDnsClassifier,
    pub(super) upstream: Option<S>,
    pub(super) preparation_error: Option<OutboundError>,
    pub(super) upstream_read_error: Option<io::Error>,
    pub(super) early_server_data: Option<Vec<u8>>,
}

enum DetectedClassification {
    Dns(TcpDnsClassifier),
    Plain(TcpDnsClassifier, Option<Vec<u8>>),
}

struct ClassifyState<S> {
    upstream: Option<S>,
    preparation_error: Option<OutboundError>,
    upstream_read_error: Option<io::Error>,
    classifier: TcpDnsClassifier,
}

pub(super) async fn handle_proxy_tcp(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) {
    report.path = TcpFlowPath::SsProxy;

    // 仅提交目标握手，分类完成前不向代理上游写入应用数据；会话停机同步取消建连。
    let mut ss_cancel = session.stop_signal();
    let family_hint = flow.ip_family_hint();
    let preparation = operations.connect_tcp(
        flow.action(),
        flow.target.clone(),
        &flow.decision.resolved_ips,
        family_hint,
        flow.deadline,
        &mut ss_cancel,
    );
    match classify_proxy(client, session, preparation).await {
        ProxyClassification::Stopped => {
            report.record_client_bytes(client);
            report.close_reason = TcpCloseReason::SessionStopped;
        }
        ProxyClassification::Failed(error) => {
            report.record_client_bytes(client);
            report.record_error(TcpCloseReason::ClassificationFailed, error);
        }
        ProxyClassification::Dns(classifier) => {
            let Some(dns_session) = classifier.into_dns_session() else {
                report.record_client_bytes(client);
                report.record_error(
                    TcpCloseReason::ClassificationFailed,
                    io::Error::new(io::ErrorKind::InvalidData, "DNS分类器未保留首帧"),
                );
                return;
            };
            serve_dns_session(operations, dns_session, client, session, report, false).await;
        }
        ProxyClassification::Plain(plain) => {
            finish_plain_proxy_tcp(operations, flow, client, session, report, plain).await;
        }
    }
}

async fn finish_plain_proxy_tcp(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
    plain: PlainClassification<OutboundTcpStream>,
) {
    let PlainClassification {
        classifier,
        mut upstream,
        preparation_error,
        upstream_read_error,
        early_server_data,
    } = plain;
    let replay = classifier.into_buffered();
    if let Some(error) = preparation_error {
        report_proxy_tcp_prep_failure(operations, flow, session, &error);
        crate::flow_log::log_outbound_error(
            Some(report.flow_id),
            "TUN TCP代理建连",
            &crate::flow_log::format_outbound_target(&flow.target),
            &error,
            session.is_stopping(),
        );
        report.record_client_bytes(client);
        report.record_error(TcpCloseReason::PreparationFailed, error.into_io_error());
        return;
    }
    if let Some(error) = upstream_read_error {
        report_proxy_tcp_read_failure(operations, flow, session, &error);
        crate::flow_log::log_io_error(
            Some(report.flow_id),
            "TUN TCP代理首包读取",
            &crate::flow_log::format_outbound_target(&flow.target),
            &error,
            session.is_stopping(),
        );
        report.record_client_bytes(client);
        report.record_error(TcpCloseReason::IoError, error);
        close_upstream(upstream.take());
        return;
    }
    let Some(upstream) = upstream else {
        report.record_client_bytes(client);
        report.record_error(
            TcpCloseReason::PreparationFailed,
            io::Error::other("普通TCP流缺少已准备的代理上游"),
        );
        return;
    };
    // 仅在确认非 DNS 的普通流量后才接入旁路追踪，避免污染连接表。
    let managed = operations.attach_verified_tcp(upstream, flow, early_server_data.is_some());
    relay_tcp(client, replay, managed, early_server_data, session, report).await;
}

pub(super) fn report_proxy_tcp_prep_failure(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    session: &TunSessionContext,
    error: &OutboundError,
) {
    if flow.decision.source == MatchSource::TempProbe
        && is_dial_probe_failure(error, session.is_stopping())
        && let Some(probe_target) = extract_probe_target(&flow.target)
        && let Some(temp_probe) = operations.temp_probe()
    {
        temp_probe.on_dial_failed(&probe_target);
    }
}

fn report_proxy_tcp_read_failure(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    session: &TunSessionContext,
    error: &io::Error,
) {
    if flow.decision.source == MatchSource::TempProbe
        && !session.is_stopping()
        && error.kind() != io::ErrorKind::Interrupted
        && let Some(probe_target) = extract_probe_target(&flow.target)
        && let Some(temp_probe) = operations.temp_probe()
    {
        temp_probe.on_dial_failed(&probe_target);
    }
}

pub(super) async fn classify_proxy<Client, Upstream, Preparation>(
    client: &mut CountedIo<Client>,
    session: &mut TunSessionContext,
    preparation: Preparation,
) -> ProxyClassification<Upstream>
where
    Client: AsyncRead + Unpin,
    Upstream: AsyncRead + Unpin,
    Preparation: Future<Output = Result<Upstream, OutboundError>>,
{
    let mut preparation = Some(Box::pin(preparation));
    let mut state = ClassifyState {
        upstream: None,
        preparation_error: None,
        upstream_read_error: None,
        classifier: TcpDnsClassifier::new(),
    };
    let detected = match detect_classification_loop(client, session, &mut preparation, &mut state).await {
        Ok(detected) => detected,
        Err(early) => return early,
    };
    match detected {
        DetectedClassification::Dns(classifier) => ProxyClassification::Dns(classifier),
        DetectedClassification::Plain(classifier, early_server_data) => {
            if !await_remaining_preparation(session, &mut preparation, &mut state).await {
                return ProxyClassification::Stopped;
            }
            ProxyClassification::Plain(PlainClassification {
                classifier,
                upstream: state.upstream,
                preparation_error: state.preparation_error,
                upstream_read_error: state.upstream_read_error,
                early_server_data,
            })
        }
    }
}

async fn detect_classification_loop<Client, Upstream, Preparation>(
    client: &mut CountedIo<Client>,
    session: &mut TunSessionContext,
    preparation: &mut Option<Pin<Box<Preparation>>>,
    state: &mut ClassifyState<Upstream>,
) -> Result<DetectedClassification, ProxyClassification<Upstream>>
where
    Client: AsyncRead + Unpin,
    Upstream: AsyncRead + Unpin,
    Preparation: Future<Output = Result<Upstream, OutboundError>>,
{
    let mut early_buffer = [0_u8; EARLY_SERVER_READ_SIZE];
    loop {
        let can_read_upstream = state.upstream.is_some() && state.upstream_read_error.is_none();
        let action = tokio::select! {
            biased;
            _ = session.stopped() => ProxyAction::Stopped,
            result = wait_preparation(preparation), if preparation.is_some() => ProxyAction::Prepared(result),
            result = read_upstream(&mut state.upstream, &mut early_buffer), if can_read_upstream => {
                ProxyAction::UpstreamRead(result)
            }
            result = state.classifier.read_next(client) => ProxyAction::Classified(result),
        };
        if let Some(outcome) = apply_proxy_action(action, preparation, state, &early_buffer) {
            return outcome;
        }
    }
}

fn apply_proxy_action<Upstream, Preparation>(
    action: ProxyAction<Upstream>,
    preparation: &mut Option<Pin<Box<Preparation>>>,
    state: &mut ClassifyState<Upstream>,
    early_buffer: &[u8],
) -> Option<Result<DetectedClassification, ProxyClassification<Upstream>>> {
    match action {
        ProxyAction::Stopped => Some(Err(ProxyClassification::Stopped)),
        ProxyAction::Prepared(result) => {
            preparation.take();
            match result {
                Ok(connection) => state.upstream = Some(connection),
                Err(error) => state.preparation_error = Some(error),
            }
            None
        }
        ProxyAction::UpstreamRead(read_res) => {
            let early = match read_res {
                Ok(0) => {
                    state.upstream_read_error = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "代理上游在分类阶段提前关闭",
                    ));
                    None
                }
                Ok(read) => early_buffer.get(..read).map(<[u8]>::to_vec),
                Err(error) => {
                    state.upstream_read_error = Some(error);
                    None
                }
            };
            let placeholder = std::mem::take(&mut state.classifier);
            Some(Ok(DetectedClassification::Plain(placeholder, early)))
        }
        ProxyAction::Classified(Ok(TcpDnsProbe::NeedMore)) => None,
        ProxyAction::Classified(Ok(TcpDnsProbe::Dns)) => {
            let placeholder = std::mem::take(&mut state.classifier);
            Some(Ok(DetectedClassification::Dns(placeholder)))
        }
        ProxyAction::Classified(Ok(TcpDnsProbe::NotDns)) => {
            let placeholder = std::mem::take(&mut state.classifier);
            Some(Ok(DetectedClassification::Plain(placeholder, None)))
        }
        ProxyAction::Classified(Err(error)) => Some(Err(ProxyClassification::Failed(error))),
    }
}

async fn await_remaining_preparation<Upstream, Preparation>(
    session: &mut TunSessionContext,
    preparation: &mut Option<Pin<Box<Preparation>>>,
    state: &mut ClassifyState<Upstream>,
) -> bool
where
    Preparation: Future<Output = Result<Upstream, OutboundError>>,
{
    if preparation.is_none() {
        return true;
    }
    let prepared = tokio::select! {
        biased;
        _ = session.stopped() => None,
        result = wait_preparation(preparation) => Some(result),
    };
    preparation.take();
    match prepared {
        None => false,
        Some(Ok(connection)) => {
            state.upstream = Some(connection);
            true
        }
        Some(Err(error)) => {
            state.preparation_error = Some(error);
            true
        }
    }
}

async fn wait_preparation<F, S>(preparation: &mut Option<Pin<Box<F>>>) -> Result<S, OutboundError>
where
    F: Future<Output = Result<S, OutboundError>>,
{
    match preparation {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

async fn read_upstream<S: AsyncRead + Unpin>(
    upstream: &mut Option<S>,
    buffer: &mut [u8],
) -> io::Result<usize> {
    match upstream {
        Some(upstream) => upstream.read(buffer).await,
        None => std::future::pending().await,
    }
}

fn close_upstream(upstream: Option<OutboundTcpStream>) {
    if let Some(upstream) = upstream {
        let _ = upstream.close();
    }
}

#[cfg(test)]
#[path = "proxy_test.rs"]
mod tests;
