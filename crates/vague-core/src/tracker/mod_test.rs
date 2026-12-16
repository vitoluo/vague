use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::*;

fn sample_meta(inbound: InboundType, network: NetworkType, host: &str) -> ConnectionMeta {
    ConnectionMeta {
        inbound_type: inbound,
        network,
        host: host.to_owned(),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 54321,
        process_name: Some("curl.exe".to_owned()),
        process_path: None,
        rule_type: "DOMAIN-SUFFIX".to_owned(),
        rule_payload: "example.com".to_owned(),
        outbound: "ProxyA".to_owned(),
    }
}

fn register_counting(
    tracker: &ConnectionTracker,
    inbound: InboundType,
    network: NetworkType,
    host: &str,
) -> (ConnectionGuard, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    let tracker_clone = tracker.clone();
    let guard = tracker.register(
        sample_meta(inbound, network, host),
        Some(Arc::new(move || {
            count_clone.fetch_add(1, Ordering::SeqCst);
            let _ = tracker_clone.snapshot();
        })),
    );
    (guard, count)
}

#[test]
fn connection_snapshot_contains_all_fields_and_shanghai_timezone() {
    let tracker = ConnectionTracker::new();
    let mut meta = sample_meta(InboundType::Http, NetworkType::Tcp, "example.com");
    meta.process_path = Some(r"C:\Tools\curl.exe".to_owned());

    let guard = tracker.register(meta.clone(), None);
    guard.add_upload(120);
    guard.add_download(340);

    let snap = tracker.sample_once();
    assert_eq!(snap.connections.len(), 1);
    let conn = &snap.connections[0];
    assert_eq!(conn.id, guard.id());
    assert_eq!(conn.inbound_type, InboundType::Http);
    assert_eq!(conn.network, NetworkType::Tcp);
    assert_eq!(conn.host, "example.com");
    assert_eq!(conn.destination_ip, meta.destination_ip);
    assert_eq!(conn.destination_port, 443);
    assert_eq!(conn.source_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(conn.source_port, 54321);
    assert_eq!(conn.process_name.as_deref(), Some("curl.exe"));
    assert_eq!(conn.process_path.as_deref(), Some(r"C:\Tools\curl.exe"));
    assert_eq!(conn.rule_type, "DOMAIN-SUFFIX");
    assert_eq!(conn.rule_payload, "example.com");
    assert_eq!(conn.outbound, "ProxyA");
    assert_eq!(conn.upload_bytes, 120);
    assert_eq!(conn.download_bytes, 340);
    assert_eq!(conn.upload_rate, 120);
    assert_eq!(conn.download_rate, 340);
    assert!(conn.start_time.ends_with("+08:00"));
    assert!(chrono::DateTime::parse_from_rfc3339(&conn.start_time).is_ok());
    assert_eq!(snap.summary.total_upload, 120);
    assert_eq!(snap.summary.total_download, 340);
    assert_eq!(snap.summary.upload_rate, 120);
    assert_eq!(snap.summary.download_rate, 340);
}

#[test]
fn short_lived_connections_are_counted_in_per_second_summary_and_totals() {
    let tracker = ConnectionTracker::new();
    let mut rx = tracker.subscribe();

    {
        let short_lived = tracker.register(
            sample_meta(InboundType::Internal, NetworkType::Tcp, "api.github.com"),
            None,
        );
        short_lived.add_upload(500);
        short_lived.add_download(1500);
    }

    assert!(tracker.snapshot().connections.is_empty());

    let snap = tracker.sample_once();
    assert!(snap.connections.is_empty());
    assert_eq!(snap.summary.total_upload, 500);
    assert_eq!(snap.summary.total_download, 1500);
    assert_eq!(snap.summary.upload_rate, 500);
    assert_eq!(snap.summary.download_rate, 1500);
    assert!(rx.has_changed().unwrap());
    assert_eq!(rx.borrow_and_update().summary, snap.summary);

    let next_snap = tracker.sample_once();
    assert_eq!(next_snap.summary.upload_rate, 0);
    assert_eq!(next_snap.summary.download_rate, 0);
}

#[test]
fn close_single_and_close_all_invoke_callbacks_outside_lock_and_trigger_cancel() {
    let tracker = ConnectionTracker::new();
    let (g1, cb1) = register_counting(&tracker, InboundType::Http, NetworkType::Tcp, "one.example");
    let (g2, cb2) = register_counting(&tracker, InboundType::Tun, NetworkType::Udp, "two.example");
    let (g3, cb3) =
        register_counting(&tracker, InboundType::Tun, NetworkType::Tcp, "three.example");

    let (id1, id2, id3) = (g1.id(), g2.id(), g3.id());
    assert!(tracker.close_connection(id1));
    assert!(!tracker.close_connection(id1));
    assert!(g1.is_cancelled() && !g2.is_cancelled() && !g3.is_cancelled());
    assert_eq!(cb1.load(Ordering::SeqCst), 1);

    let remaining: Vec<u64> = tracker
        .snapshot()
        .connections
        .into_iter()
        .map(|item| item.id)
        .collect();
    assert_eq!(remaining, vec![id2, id3]);

    assert_eq!(tracker.close_all_connections(), 2);
    assert!(g2.is_cancelled() && g3.is_cancelled());
    assert_eq!(cb2.load(Ordering::SeqCst), 1);
    assert_eq!(cb3.load(Ordering::SeqCst), 1);
    assert!(tracker.snapshot().connections.is_empty());
}

#[tokio::test]
async fn tracked_io_counts_uploads_and_downloads() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(
        sample_meta(InboundType::Http, NetworkType::Tcp, "io.example"),
        None,
    );
    let (client_end, mut peer_end) = duplex(1024);
    let mut tracked = TrackedIo::new(client_end, guard.counter());

    let peer_task = tokio::spawn(async move {
        let mut buf = [0_u8; 5];
        peer_end.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        peer_end.write_all(b"response").await.unwrap();
        peer_end.shutdown().await.unwrap();
    });

    tracked.write_all(b"hello").await.unwrap();
    tracked.flush().await.unwrap();
    let mut incoming = Vec::new();
    tracked.read_to_end(&mut incoming).await.unwrap();
    assert_eq!(incoming, b"response");
    peer_task.await.unwrap();

    let snap = tracker.sample_once();
    assert_eq!(snap.connections[0].upload_bytes, 5);
    assert_eq!(snap.connections[0].download_bytes, 8);
    assert_eq!(snap.summary.total_upload, 5);
    assert_eq!(snap.summary.total_download, 8);

    drop(guard);
    tracker.shutdown();
}

#[test]
fn short_lived_and_closed_connections_are_buffered_for_next_sample_only() {
    let tracker = ConnectionTracker::new();

    {
        let short = tracker.register(
            sample_meta(InboundType::Http, NetworkType::Tcp, "short.example"),
            None,
        );
        short.add_upload(321);
        short.add_download(654);
    }

    let forced = tracker.register(
        sample_meta(InboundType::Tun, NetworkType::Udp, "forced.example"),
        None,
    );
    forced.add_upload(100);
    forced.add_download(200);
    let forced_id = forced.id();
    assert!(tracker.close_connection(forced_id));
    drop(forced);

    let readonly = tracker.snapshot();
    assert!(readonly.connections.is_empty());
    assert!(readonly.closed_connections.is_empty());

    let snap = tracker.sample_once();
    assert!(snap.connections.is_empty());
    assert_eq!(snap.closed_connections.len(), 2);
    assert_eq!(snap.closed_connections[0].host, "short.example");
    assert_eq!(snap.closed_connections[0].upload_bytes, 321);
    assert_eq!(snap.closed_connections[0].download_bytes, 654);
    assert_eq!(snap.closed_connections[1].id, forced_id);
    assert_eq!(snap.closed_connections[1].upload_bytes, 100);
    assert_eq!(snap.closed_connections[1].download_bytes, 200);

    let next = tracker.sample_once();
    assert!(next.closed_connections.is_empty());
}

#[test]
fn recently_closed_buffer_is_bounded_and_drops_oldest() {
    let tracker = ConnectionTracker::new();
    for idx in 0..(MAX_RECENTLY_CLOSED + 25) {
        let guard = tracker.register(
            sample_meta(InboundType::Http, NetworkType::Tcp, &format!("h{idx}.test")),
            None,
        );
        drop(guard);
    }

    let snap = tracker.sample_once();
    assert_eq!(snap.closed_connections.len(), MAX_RECENTLY_CLOSED);
    assert_eq!(snap.closed_connections.first().unwrap().host, "h25.test");
    assert_eq!(
        snap.closed_connections.last().unwrap().host,
        format!("h{}.test", MAX_RECENTLY_CLOSED + 24)
    );
}

#[tokio::test]
async fn maybe_tracked_io_tracks_or_bypasses_transparently() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(
        sample_meta(InboundType::Tun, NetworkType::Tcp, "tracked.example"),
        None,
    );

    let (client, mut peer) = duplex(128);
    let mut tracked = MaybeTrackedIo::Tracked(TrackedIo::new(client, guard.counter()));
    tracked.add_download(7);
    tracked.write_all(b"upload!").await.unwrap();
    let mut recv_buf = [0_u8; 7];
    peer.read_exact(&mut recv_buf).await.unwrap();
    assert_eq!(&recv_buf, b"upload!");

    peer.write_all(b"down").await.unwrap();
    let mut down_buf = [0_u8; 4];
    tracked.read_exact(&mut down_buf).await.unwrap();
    assert_eq!(&down_buf, b"down");
    assert_eq!(tracker.snapshot().connections[0].download_bytes, 11);

    let (u_client, mut u_peer) = duplex(128);
    let mut untracked = MaybeTrackedIo::Untracked(u_client);
    untracked.add_download(99);
    untracked.write_all(b"raw").await.unwrap();
    let mut raw_buf = [0_u8; 3];
    u_peer.read_exact(&mut raw_buf).await.unwrap();
    assert_eq!(&raw_buf, b"raw");
    assert_eq!(tracker.snapshot().summary.total_upload, 7);
    assert_eq!(tracker.snapshot().summary.total_download, 11);
    drop(tracked);
    drop(guard);
    tracker.shutdown();
}

#[test]
fn current_download_and_sample_hook_run_outside_tracker_state_lock() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(
        sample_meta(InboundType::Http, NetworkType::Tcp, "hook.example"),
        None,
    );
    assert_eq!(guard.counter().current_download(), 0);
    guard.add_download(512);
    assert_eq!(guard.counter().current_download(), 512);

    let hook_hits = Arc::new(AtomicUsize::new(0));
    let tracker_clone = tracker.clone();
    let hits_clone = Arc::clone(&hook_hits);
    tracker.set_sample_hook(Arc::new(move |snapshot, _sample_at| {
        let live = tracker_clone.snapshot();
        assert_eq!(live.connections.len(), snapshot.connections.len());
        hits_clone.fetch_add(1, Ordering::Relaxed);
    }));

    let _ = tracker.sample_once();
    assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
    drop(guard);
    tracker.shutdown();
}

#[test]
fn close_connections_matching_closes_only_predicated_entries_outside_lock() {
    let tracker = ConnectionTracker::new();
    let (g1, cb_hits) =
        register_counting(&tracker, InboundType::Http, NetworkType::Tcp, "target.test");
    let mut g2_meta = sample_meta(InboundType::Tun, NetworkType::Tcp, "other.test");
    g2_meta.outbound = "DIRECT".to_owned();
    let g2 = tracker.register(g2_meta, None);

    let closed = tracker.close_connections_matching(|meta| meta.host == "target.test");
    assert_eq!(closed, 1);
    assert_eq!(cb_hits.load(Ordering::SeqCst), 1);
    assert!(*g1.cancel_signal().borrow());
    assert!(!*g2.cancel_signal().borrow());
    assert_eq!(tracker.snapshot().connections.len(), 1);
    drop(g1);
    drop(g2);
    tracker.shutdown();
}
