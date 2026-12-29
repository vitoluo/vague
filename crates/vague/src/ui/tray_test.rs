use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::begin_quit_with;

#[test]
fn begin_quit_with_returns_immediately_is_idempotent_and_quits_after_cleanup() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    static CLEANUP_DONE: AtomicBool = AtomicBool::new(false);
    static CLEANUP_CALLS: AtomicUsize = AtomicUsize::new(0);

    let hidden = Arc::new(AtomicBool::new(false));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let (quit_tx, quit_rx) = std::sync::mpsc::channel::<()>();

    let hidden_flag = Arc::clone(&hidden);
    let launched = begin_quit_with(
        &STARTED,
        &CLEANUP_DONE,
        move || hidden_flag.store(true, Ordering::Release),
        move || async move {
            CLEANUP_CALLS.fetch_add(1, Ordering::AcqRel);
            let _ = release_rx.await;
        },
        move || {
            let _ = quit_tx.send(());
        },
    );

    assert!(launched);
    assert!(hidden.load(Ordering::Acquire));
    assert!(!CLEANUP_DONE.load(Ordering::Acquire));
    assert!(quit_rx.try_recv().is_err());

    let duplicate = begin_quit_with(
        &STARTED,
        &CLEANUP_DONE,
        || panic!("重复退出不应再次隐藏窗口"),
        || async { panic!("重复退出不应再次执行清理") },
        || {},
    );
    assert!(!duplicate);

    let _ = release_tx.send(());
    let received = quit_rx.recv_timeout(Duration::from_secs(2));
    assert!(received.is_ok(), "异步清理完成后应触发退出事件循环");
    assert!(CLEANUP_DONE.load(Ordering::Acquire));
    assert_eq!(CLEANUP_CALLS.load(Ordering::Acquire), 1);
}
