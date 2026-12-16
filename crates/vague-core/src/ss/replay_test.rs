use super::{OLD_SERVER_ID_IDLE, PacketWindow, ServerReplay};
use tokio::time::Instant;

#[test]
fn packet_window_accepts_reordering_and_rejects_duplicate_or_old_ids() {
    let mut window = PacketWindow::new();

    assert!(window.accept(10_000));
    assert!(window.accept(9_997));
    assert!(!window.accept(9_997));
    assert!(window.accept(10_001));
    assert!(!window.accept(10_000));
    assert!(window.accept(10_001 + 8128));
    assert!(!window.accept(10_001));
}

#[test]
fn packet_window_enforces_backward_boundary_and_large_forward_jump() {
    let mut window = PacketWindow::new();
    assert!(window.accept(20_000));
    assert!(window.accept(20_000 - 8128));
    assert!(!window.accept(20_000 - 8129));

    assert!(window.accept(20_000 + 8192));
    assert!(!window.accept(20_000));
    assert!(window.accept(u64::MAX));
    assert!(!window.accept(20_000 + 8192));
}

#[test]
fn server_windows_are_independent_and_keep_only_two_ids() {
    let now = Instant::now();
    let mut replay = ServerReplay::new();

    assert!(replay.accept(11, 10, now));
    assert!(replay.accept(22, 10, now));
    assert!(!replay.accept(11, 10, now));
    assert!(!replay.accept(22, 10, now));
    assert!(!replay.accept(33, 10, now + std::time::Duration::from_secs(59)));
}

#[test]
fn third_server_id_waits_for_old_slot_last_valid_packet() {
    let start = Instant::now();
    let mut replay = ServerReplay::new();

    assert!(replay.accept(11, 1, start));
    assert!(replay.accept(22, 1, start));
    assert!(!replay.accept(
        33,
        1,
        start + OLD_SERVER_ID_IDLE - std::time::Duration::from_nanos(1)
    ));

    let old_last_valid = start + OLD_SERVER_ID_IDLE - std::time::Duration::from_nanos(1);
    assert!(replay.accept(11, 2, old_last_valid));
    assert!(!replay.accept(
        33,
        1,
        old_last_valid + OLD_SERVER_ID_IDLE - std::time::Duration::from_nanos(1)
    ));
    assert!(replay.accept(33, 1, old_last_valid + OLD_SERVER_ID_IDLE));

    assert!(replay.accept(11, 3, old_last_valid + OLD_SERVER_ID_IDLE));
}

#[test]
fn invalid_replay_does_not_refresh_old_slot_time() {
    let start = Instant::now();
    let mut replay = ServerReplay::new();
    assert!(replay.accept(11, 1, start));
    assert!(replay.accept(22, 1, start));

    let late = start + OLD_SERVER_ID_IDLE - std::time::Duration::from_secs(1);
    assert!(!replay.accept(11, 1, late));
    assert!(!replay.accept(33, 1, late));
    assert!(replay.accept(33, 1, start + OLD_SERVER_ID_IDLE));
}
