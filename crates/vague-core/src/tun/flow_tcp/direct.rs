use std::io;

use tokio::io::AsyncWriteExt;

use super::tcp_io::ReplayStream;
use super::{
    CountedClient, TcpCloseReason, TcpFlowOperations, TcpFlowPath, TcpFlowReport, serve_dns_session,
};
use crate::{
    dns::{TcpDnsClassifier, TcpDnsProbe},
    inbound::tun::TunFlowDecision,
    pipeline::ManagedTcpStream,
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
    let direct_prefix = if super::super::is_tun_dns_endpoint(flow.original.destination) {
        match classify_direct_dns_prefix(operations, flow, client, session, report).await {
            DirectPrefixResult::Continue(prefix) => prefix,
            DirectPrefixResult::Handled => return,
        }
    } else {
        Vec::new()
    };

    report.path = TcpFlowPath::Direct;
    let Some(managed) = connect_direct_managed_tcp(operations, flow, client, session, report).await else {
        return;
    };
    relay_tcp(client, direct_prefix, managed, None, session, report).await;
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
            Ok(TcpDnsProbe::NeedMore) => continue,
            Ok(TcpDnsProbe::NotDns) => return DirectPrefixResult::Continue(classifier.into_buffered()),
            Ok(TcpDnsProbe::Dns) => {
                serve_dns_session(operations, classifier, client, session, report, flow.is_excluded_dns()).await;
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
) -> Option<ManagedTcpStream> {
    let mut connect_cancel = session.stop_signal();
    tokio::select! {
        biased;
        _ = session.stopped() => {
            report.close_reason = TcpCloseReason::SessionStopped;
            report.record_client_bytes(client);
            None
        }
        result = operations.connect_managed_tcp(flow, &mut connect_cancel) => match result {
            Ok(stream) => Some(stream),
            Err(error) => {
                crate::flow_log::log_outbound_error(
                    Some(session.id().get()),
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
        let _ = managed.close_now().await;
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
    let _ = replay_client;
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
                Some(session.id().get()),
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
    let _ = managed.close_now().await;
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
                Some(session.id().get()),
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
