use std::sync::atomic::Ordering;
use tokio::time::Instant;

use super::{
    ActiveConnection, ConnectionSnapshot, MAX_RECENTLY_CLOSED, TrackerInner, TrackerSnapshot,
    TrackerState, TrafficSummary,
};

pub(super) fn build_connection_snapshot(
    id: u64,
    entry: &ActiveConnection,
    upload_bytes: u64,
    download_bytes: u64,
    upload_rate: u64,
    download_rate: u64,
) -> ConnectionSnapshot {
    ConnectionSnapshot {
        id,
        inbound_type: entry.meta.inbound_type,
        network: entry.meta.network,
        host: entry.meta.host.clone(),
        destination_ip: entry.meta.destination_ip,
        destination_port: entry.meta.destination_port,
        source_ip: entry.meta.source_ip,
        source_port: entry.meta.source_port,
        process_name: entry.meta.process_name.clone(),
        process_path: entry.meta.process_path.clone(),
        rule_type: entry.meta.rule_type.clone(),
        rule_payload: entry.meta.rule_payload.clone(),
        outbound: entry.meta.outbound.clone(),
        upload_bytes,
        download_bytes,
        upload_rate,
        download_rate,
        start_time: entry.start_time.clone(),
    }
}

pub(super) fn finalize_closed_entry(
    state: &mut TrackerState,
    id: u64,
    entry: &ActiveConnection,
) {
    if state.recently_closed.len() >= MAX_RECENTLY_CLOSED {
        state.recently_closed.pop_front();
    }
    let up = entry.upload_bytes.load(Ordering::Relaxed);
    let down = entry.download_bytes.load(Ordering::Relaxed);
    state
        .recently_closed
        .push_back(build_connection_snapshot(id, entry, up, down, 0, 0));
}

pub(super) fn trigger_close(entry: ActiveConnection) {
    entry.cancel_tx.send_replace(true);
    if let Some(close_cb) = entry.close_cb {
        close_cb();
    }
}

fn sample_active_connections(state: &mut TrackerState) -> Vec<ConnectionSnapshot> {
    let mut connections = Vec::with_capacity(state.active.len());
    for (&id, entry) in &mut state.active {
        let current_up = entry.upload_bytes.load(Ordering::Relaxed);
        let current_down = entry.download_bytes.load(Ordering::Relaxed);
        let up_rate = current_up.saturating_sub(entry.last_sampled_upload);
        let down_rate = current_down.saturating_sub(entry.last_sampled_download);
        entry.last_sampled_upload = current_up;
        entry.last_sampled_download = current_down;
        entry.last_upload_rate = up_rate;
        entry.last_download_rate = down_rate;
        connections.push(build_connection_snapshot(
            id,
            entry,
            current_up,
            current_down,
            up_rate,
            down_rate,
        ));
    }
    connections.sort_unstable_by_key(|item| item.id);
    connections
}

pub(super) fn sample_once_inner(inner: &TrackerInner) -> TrackerSnapshot {
    let total_upload = inner.total_upload.load(Ordering::Relaxed);
    let total_download = inner.total_download.load(Ordering::Relaxed);
    let snapshot = {
        let mut state = inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let upload_rate = total_upload.saturating_sub(state.last_total_upload);
        let download_rate = total_download.saturating_sub(state.last_total_download);
        state.last_total_upload = total_upload;
        state.last_total_download = total_download;
        state.last_upload_rate = upload_rate;
        state.last_download_rate = download_rate;
        let connections = sample_active_connections(&mut state);
        let closed_connections: Vec<ConnectionSnapshot> =
            std::mem::take(&mut state.recently_closed).into_iter().collect();
        TrackerSnapshot {
            summary: TrafficSummary {
                upload_rate,
                download_rate,
                total_upload,
                total_download,
            },
            connections,
            closed_connections,
        }
    };
    inner.snapshot_tx.send_replace(snapshot.clone());
    notify_sample_hook(inner, &snapshot, Instant::now());
    snapshot
}

fn notify_sample_hook(inner: &TrackerInner, snapshot: &TrackerSnapshot, sample_at: Instant) {
    let hook = inner
        .sample_hook
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(hook) = hook {
        hook(snapshot, sample_at);
    }
}

pub(super) fn format_shanghai_rfc3339() -> String {
    let offset = chrono::FixedOffset::east_opt(8 * 3600).expect("Asia/Shanghai 时区偏移有效");
    chrono::Utc::now().with_timezone(&offset).to_rfc3339()
}
