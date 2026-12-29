use std::sync::Arc;

use tokio::sync::watch;

use super::state::{ClientInner, PendingCall, ShutdownOutcome, TrackerAssembly};
use super::telemetry::CoreLogLine;
use crate::{
    ControlMessage, ErrorCode, FramedConnection, HANDSHAKE_STREAM_ID, IpcError, IpcFrame,
    TrackerSnapshot,
    protocol::{FramedReader, FramedWriter, receive_split, send_split},
};

pub(super) async fn run_io_supervisor(
    connection: FramedConnection,
    inner: Arc<ClientInner>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = connection.split();
    let stop_error = tokio::select! {
        biased;
        _ = stop_rx.wait_for(|stopped| *stopped) => IpcError::PeerDisconnected,
        error = run_client_reader(&mut reader, &inner) => error,
        error = run_client_writer(&mut writer, &inner) => error,
    };

    if let Ok(mut reunited) = FramedConnection::reunite(reader, writer) {
        reunited.assume_flushed();
    }

    if stop_error != IpcError::PeerDisconnected {
        let mut fatal = inner
            .fatal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fatal.is_none() {
            *fatal = Some(stop_error);
        }
    }

    let reported_error = *inner.session_error_tx.borrow();
    fail_all_waiters(&inner, stop_error, reported_error);
    inner.telemetry.clear_memory();
    inner.disconnected.send_replace(true);
}

async fn run_client_writer(writer: &mut FramedWriter, inner: &ClientInner) -> IpcError {
    loop {
        let next = {
            let mut outbound = inner
                .outbound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(error) = outbound.closed {
                return error;
            }
            outbound.queue.pop_next()
        };
        let Some((frame, waiter)) = next else {
            inner.outbound_notify.notified().await;
            continue;
        };

        let stream_id = frame.header.stream_id;
        if let Some(call) = waiter {
            inner
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(stream_id, call);
        }

        if let Err(error) = send_split(writer, &frame).await {
            if let Some(call) = inner
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&stream_id)
            {
                call.fail(error);
            }
            return error;
        }
    }
}

async fn run_client_reader(reader: &mut FramedReader, inner: &ClientInner) -> IpcError {
    let mut tracker_assembly: Option<TrackerAssembly> = None;
    loop {
        match receive_split(reader).await {
            Ok(Some(frame)) => {
                if let Err(error) = handle_incoming_frame(inner, &mut tracker_assembly, frame) {
                    return error;
                }
            }
            Ok(None) => return IpcError::PeerDisconnected,
            Err(error) => return error,
        }
    }
}

pub(super) fn handle_incoming_frame(
    inner: &ClientInner,
    tracker_assembly: &mut Option<TrackerAssembly>,
    frame: IpcFrame,
) -> Result<(), IpcError> {
    let stream_id = frame.header.stream_id;
    let is_end = frame.header.is_end_stream();

    match frame.message {
        ControlMessage::DataPlaneState { state } => {
            inner.data_plane_state.send_replace(state);
            Ok(())
        }
        ControlMessage::Memory { bytes } => {
            inner.telemetry.update_memory(bytes);
            Ok(())
        }
        ControlMessage::Log {
            time,
            level,
            message,
        } => {
            inner
                .telemetry
                .push_log(CoreLogLine { time, level, message });
            Ok(())
        }
        ControlMessage::TrackerSnapshotChunk {
            summary,
            connections,
            closed_connections,
        } => {
            if let Some(current) = tracker_assembly.as_ref()
                && stream_id < current.stream_id
            {
                return Ok(());
            }
            if tracker_assembly
                .as_ref()
                .is_none_or(|current| current.stream_id < stream_id)
            {
                *tracker_assembly = Some(TrackerAssembly {
                    stream_id,
                    summary: None,
                    connections: Vec::new(),
                    closed_connections: Vec::new(),
                });
            }
            if let Some(assembly) = tracker_assembly.as_mut() {
                if let Some(summary) = summary {
                    assembly.summary = Some(summary);
                }
                assembly.connections.extend(connections);
                assembly.closed_connections.extend(closed_connections);
                if is_end && let Some(completed) = tracker_assembly.take() {
                    let snapshot = TrackerSnapshot {
                        summary: completed.summary.unwrap_or_default(),
                        connections: completed.connections,
                        closed_connections: completed.closed_connections,
                    };
                    let _ = inner.tracker_tx.send(snapshot);
                }
            }
            Ok(())
        }
        ControlMessage::Error { code } if stream_id == HANDSHAKE_STREAM_ID => {
            inner.session_error_tx.send_replace(Some(code));
            Ok(())
        }
        other => dispatch_response_frame(inner, stream_id, is_end, other),
    }
}

pub(super) fn dispatch_response_frame(
    inner: &ClientInner,
    stream_id: u64,
    is_end: bool,
    message: ControlMessage,
) -> Result<(), IpcError> {
    if matches!(message, ControlMessage::RulesChunk { .. }) {
        let completed = {
            let mut pending = inner
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(call) = pending.get_mut(&stream_id) else {
                return Err(IpcError::InvalidMessage);
            };
            match (call, message) {
                (
                    PendingCall::GetRules { rules, .. },
                    ControlMessage::RulesChunk { rules: part },
                ) => {
                    rules.extend(part);
                    if is_end {
                        pending.remove(&stream_id)
                    } else {
                        None
                    }
                }
                _ => {
                    let removed = pending.remove(&stream_id);
                    drop(pending);
                    if let Some(call) = removed {
                        call.fail(IpcError::InvalidMessage);
                    }
                    return Ok(());
                }
            }
        };
        if let Some(PendingCall::GetRules { rules, waiter }) = completed {
            let _ = waiter.send(Ok(rules));
        }
        return Ok(());
    }

    let removed = inner
        .pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&stream_id);

    let Some(call) = removed else {
        fail_pending_shutdown(inner, IpcError::InvalidMessage);
        return Ok(());
    };

    if let ControlMessage::Error { code } = message {
        call.fail(IpcError::RemoteError(code));
        return Ok(());
    }

    if !is_end {
        call.fail(IpcError::InvalidMessage);
        return Ok(());
    }

    match (call, message) {
        (PendingCall::ApplySnapshot(tx), ControlMessage::SnapshotApplied)
        | (PendingCall::CoreUnavailable(tx), ControlMessage::CoreUnavailableApplied)
        | (PendingCall::ReloadRules(tx), ControlMessage::RulesReloaded)
        | (PendingCall::ReloadProbeConfig(tx), ControlMessage::ProbeConfigReloaded)
        | (PendingCall::ReloadProxyConfig(tx), ControlMessage::ProxyConfigReloaded)
        | (PendingCall::ReloadGeoData(tx), ControlMessage::GeoDataReloaded) => {
            let _ = tx.send(Ok(()));
        }
        (PendingCall::CloseConnection(tx), ControlMessage::ConnectionClosed { closed, .. }) => {
            let _ = tx.send(Ok(closed));
        }
        (PendingCall::CloseAllConnections(tx), ControlMessage::AllConnectionsClosed { count }) => {
            let _ = tx.send(Ok(count));
        }
        (PendingCall::Shutdown(tx), ControlMessage::Complete) => {
            let reported_error = *inner.session_error_tx.borrow();
            let outcome = ShutdownOutcome::Complete { reported_error };
            *inner
                .shutdown_outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome);
            let _ = tx.send(Ok(outcome));
        }
        (call, _) => {
            call.fail(IpcError::InvalidMessage);
        }
    }
    Ok(())
}

fn fail_pending_shutdown(inner: &ClientInner, error: IpcError) {
    let shutdown_keys: Vec<u64> = {
        let pending = inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending
            .iter()
            .filter_map(|(&id, call)| matches!(call, PendingCall::Shutdown(_)).then_some(id))
            .collect()
    };
    for key in shutdown_keys {
        if let Some(call) = inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key)
        {
            call.fail(error);
        }
    }
}

pub(super) fn fail_all_waiters(
    inner: &ClientInner,
    error: IpcError,
    reported_error: Option<ErrorCode>,
) {
    let queued = {
        let mut outbound = inner
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if outbound.closed.is_none() {
            outbound.closed = Some(error);
        }
        outbound.queue.drain_waiters()
    };
    for call in queued {
        resolve_call_on_disconnect(call, inner, error, reported_error);
    }

    let pending: Vec<(u64, PendingCall)> = inner
        .pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .drain()
        .collect();
    for (_, call) in pending {
        resolve_call_on_disconnect(call, inner, error, reported_error);
    }
}

fn resolve_call_on_disconnect(
    call: PendingCall,
    inner: &ClientInner,
    error: IpcError,
    reported_error: Option<ErrorCode>,
) {
    match call {
        PendingCall::Shutdown(tx) if error == IpcError::PeerDisconnected => {
            let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
            *inner
                .shutdown_outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome);
            let _ = tx.send(Ok(outcome));
        }
        other => other.fail(error),
    }
}
