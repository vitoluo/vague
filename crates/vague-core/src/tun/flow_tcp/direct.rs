use std::io;

use tokio::io::AsyncWriteExt;

use super::tcp_io::ReplayStream;
use super::{
    CountedClient, TcpCloseReason, TcpFlowOperations, TcpFlowPath, TcpFlowReport, serve_dns_session,
};
use crate::{
    dns::{TcpDnsClassifier, TcpDnsProbe},
    inbound::tun::TunFlowDecision,
    pipeline::{ManagedTcpOutcome, ManagedTcpStream},
    tun_flow::TunSessionContext,
};

enum DirectPrefixResult {
    Continue(Vec<u8>),
    Handled,
}

pub(super) async fn handle_direct_tcp(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) {
    let pools = operations.fake_ip_pools();
    let direct_prefix = if super::super::is_tun_dns_endpoint(flow.original.destination, &pools) {
        match classify_direct_dns_prefix(operations, flow, client, session, report).await {
            DirectPrefixResult::Continue(prefix) => prefix,
            DirectPrefixResult::Handled => return,
        }
    } else {
        Vec::new()
    };

    report.path = TcpFlowPath::Direct;
    let Some(outcome) = connect_direct_managed_tcp(operations, flow, client, session, report).await else {
        return;
    };
    if let (Some(probe_deadline), Some(replay_ctx)) =
        (outcome.direct_probe_deadline, outcome.replay_ctx)
    {
        let relay = crate::pipeline::relay_with_ttfb_replay(
            &mut *client,
            outcome.stream,
            direct_prefix,
            probe_deadline,
            replay_ctx,
            session.stop_signal(),
        )
        .await;
        if relay.replayed {
            report.path = TcpFlowPath::SsProxy;
        }
        report.record_client_bytes(client);
        match relay.io_error {
            None if relay.stopped => report.close_reason = TcpCloseReason::SessionStopped,
            None => report.close_reason = TcpCloseReason::Completed,
            Some(error) if error.kind() == io::ErrorKind::Interrupted && session.is_stopping() => {
                report.close_reason = TcpCloseReason::SessionStopped;
            }
            Some(error) => {
                crate::flow_log::log_io_error(
                    Some(report.flow_id),
                    "TUN TCP首包重放转发",
                    &crate::flow_log::format_outbound_target(&flow.target),
                    &error,
                    session.is_stopping(),
                );
                report.record_error(TcpCloseReason::IoError, error);
            }
        }
        return;
    }
    relay_tcp(client, direct_prefix, outcome.stream, None, session, report).await;
}

async fn classify_direct_dns_prefix(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) -> DirectPrefixResult {
    let mut classifier = TcpDnsClassifier::new();
    loop {
        let probe = tokio::select! {
            biased;
            _ = session.stopped() => {
                report.close_reason = TcpCloseReason::SessionStopped;
                report.record_client_bytes(client);
                return DirectPrefixResult::Handled;
            }
            result = classifier.read_next(client) => result,
        };
        match probe {
            Ok(TcpDnsProbe::NeedMore) => {}
            Ok(TcpDnsProbe::NotDns) => return DirectPrefixResult::Continue(classifier.into_buffered()),
            Ok(TcpDnsProbe::Dns) => {
                let Some(dns_session) = classifier.into_dns_session() else {
                    report.record_client_bytes(client);
                    report.record_error(
                        TcpCloseReason::ClassificationFailed,
                        io::Error::new(io::ErrorKind::InvalidData, "DNS分类器未保留首帧"),
                    );
                    return DirectPrefixResult::Handled;
                };
                serve_dns_session(operations, dns_session, client, session, report, flow.is_excluded_dns()).await;
                return DirectPrefixResult::Handled;
            }
            Err(error) => {
                report.record_client_bytes(client);
                report.record_error(TcpCloseReason::ClassificationFailed, error);
                return DirectPrefixResult::Handled;
            }
        }
    }
}

async fn connect_direct_managed_tcp(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) -> Option<ManagedTcpOutcome> {
    let mut connect_cancel = session.stop_signal();
    tokio::select! {
        biased;
        _ = session.stopped() => {
            report.close_reason = TcpCloseReason::SessionStopped;
            report.record_client_bytes(client);
            None
        }
        result = operations.connect_managed_tcp_for_replay(flow, &mut connect_cancel) => match result {
            Ok(outcome) => Some(outcome),
            Err(error) => {
                crate::flow_log::log_outbound_error(
                    Some(report.flow_id),
                    "TUN TCP直连建连",
                    &crate::flow_log::format_outbound_target(&flow.target),
                    &error,
                    session.is_stopping(),
                );
                let io_err = error.into_io_error();
                report.record_client_bytes(client);
                if io_err.kind() == io::ErrorKind::Interrupted && session.is_stopping() {
                    report.close_reason = TcpCloseReason::SessionStopped;
                } else {
                    report.record_error(TcpCloseReason::PreparationFailed, io_err);
                }
                None
            }
        }
    }
}

pub(super) async fn relay_tcp(
    client: &mut CountedClient,
    replay: Vec<u8>,
    mut managed: ManagedTcpStream,
    early_server_data: Option<Vec<u8>>,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) {
    let mut force_close_rx = managed.cancel_signal();
    if let Some(early) = early_server_data
        && !write_early_server_data(client, &mut managed, &early, session, &mut force_close_rx, report).await
    {
        let _ = managed.close_now();
        return;
    }
    let mut replay_client = ReplayStream::new(&mut *client, replay);
    let transfer = if session.is_stopping() || managed.is_cancelled() {
        None
    } else {
        tokio::select! {
            biased;
            _ = session.stopped() => None,
            _ = force_close_rx.changed() => None,
            result = crate::relay::relay_bidirectional(&mut replay_client, &mut managed) => Some(result),
        }
    };
    report.record_client_bytes(client);
    match transfer {
        None => report.close_reason = TcpCloseReason::SessionStopped,
        Some(Ok(_)) => report.close_reason = TcpCloseReason::Completed,
        Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted && session.is_stopping() => {
            report.close_reason = TcpCloseReason::SessionStopped;
        }
        Some(Err(error)) => {
            let target = report
                .effective_target
                .as_ref()
                .map_or_else(
                    || report.original.destination.to_string(),
                    crate::flow_log::format_outbound_target,
                );
            crate::flow_log::log_io_error(
                Some(report.flow_id),
                "TUN TCP转发",
                &target,
                &error,
                session.is_stopping(),
            );
            report.record_error(TcpCloseReason::IoError, error);
        }
    }
    if report.close_reason == TcpCloseReason::SessionStopped {
        managed.disarm_probe_verify();
    }
    let _ = managed.close_now();
}

async fn write_early_server_data(
    client: &mut CountedClient,
    managed: &mut ManagedTcpStream,
    early: &[u8],
    session: &mut TunSessionContext,
    force_close_rx: &mut tokio::sync::watch::Receiver<bool>,
    report: &mut TcpFlowReport,
) -> bool {
    managed.add_download(early.len() as u64);
    let write_result = if session.is_stopping() || managed.is_cancelled() {
        None
    } else {
        tokio::select! {
            biased;
            _ = session.stopped() => None,
            _ = force_close_rx.changed() => None,
            result = client.write_all(early) => Some(result),
        }
    };
    match write_result {
        Some(Ok(())) => true,
        None => {
            report.record_client_bytes(client);
            report.close_reason = TcpCloseReason::SessionStopped;
            managed.disarm_probe_verify();
            false
        }
        Some(Err(error)) => {
            crate::flow_log::log_io_error(
                Some(report.flow_id),
                "TUN TCP写首包数据",
                &report.original.destination.to_string(),
                &error,
                session.is_stopping(),
            );
            report.record_client_bytes(client);
            report.record_error(TcpCloseReason::IoError, error);
            false
        }
    }
}

#[cfg(test)]
#[path = "direct_test.rs"]
mod tests;
