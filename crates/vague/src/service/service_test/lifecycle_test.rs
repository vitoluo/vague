use super::*;

#[test]
fn stop_ruleset_refresh_synchronizes_with_commit_lock_barrier() {
    let mut lifecycle = Lifecycle {
        root: PathBuf::from("."),
        current: None,
        ordinary_restart_attempts: 0,
        last_applied_revision: None,
        ruleset_refresh: ruleset::RefreshTaskGroup::empty(),
        ruleset_generation: Arc::new(AtomicU64::new(1)),
        ruleset_commit_lock: Arc::new(Mutex::new(())),
        ruleset_revision: Some((1, 1)),
    };

    let commit_lock = Arc::clone(&lifecycle.ruleset_commit_lock);
    let generation = Arc::clone(&lifecycle.ruleset_generation);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let seen_gen_while_locked = Arc::new(AtomicU64::new(0));
    let seen_clone = Arc::clone(&seen_gen_while_locked);

    let writer = std::thread::spawn(move || {
        let _guard = commit_lock.lock().unwrap();
        entered_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        seen_clone.store(generation.load(Ordering::Acquire), Ordering::Release);
    });
    entered_rx.recv().unwrap();

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let stopper = std::thread::spawn(move || {
        stop_ruleset_refresh(&mut lifecycle);
        done_tx
            .send((
                lifecycle.ruleset_generation.load(Ordering::Acquire),
                lifecycle.ruleset_revision,
            ))
            .unwrap();
    });

    assert!(done_rx.recv_timeout(Duration::from_millis(60)).is_err());
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    let (next_gen, next_rev) = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    stopper.join().unwrap();

    assert_eq!(seen_gen_while_locked.load(Ordering::Acquire), 1);
    assert_eq!(next_gen, 2);
    assert_eq!(next_rev, None);
}

#[test]
fn publish_actual_proxy_and_tun_reemit_even_when_unchanged() {
    let mut proxy_rx = crate::event::subscribe_system_proxy();
    let mut tun_rx = crate::event::subscribe_tun_proxy();
    let _ = *proxy_rx.borrow_and_update();
    let _ = *tun_rx.borrow_and_update();

    publish_actual_system_proxy(system_proxy_active());
    publish_actual_tun(tun_proxy_active());

    assert!(proxy_rx.has_changed().unwrap());
    assert!(tun_rx.has_changed().unwrap());
}

async fn assert_addr_cleared_before_signal_false() {
    let mut watcher = proxy_active_signal().subscribe();
    assert!(*watcher.borrow_and_update());
    let observed = tokio::spawn(async move {
        watcher.changed().await.unwrap();
        (*watcher.borrow_and_update(), active_http_proxy_addr())
    });
    tokio::task::yield_now().await;
    publish_actual_system_proxy(false);
    let (active, addr_at_signal) = observed.await.unwrap();
    assert!(!active);
    assert_eq!(addr_at_signal, None);
}

#[test]
fn proxy_active_signal_tracks_system_proxy_or_tun_and_clears_addr_before_false() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_actual_system_proxy(false);
    publish_actual_tun(false);
    let mut rx = proxy_active_signal().subscribe();
    assert!(!*rx.borrow_and_update());

    set_active_http_proxy_addr(Some("127.0.0.1:7890".parse().unwrap()));
    publish_actual_system_proxy(true);
    assert!(rx.has_changed().unwrap() && *rx.borrow_and_update());

    publish_actual_tun(true);
    assert!(!rx.has_changed().unwrap() && *rx.borrow_and_update());

    publish_actual_system_proxy(false);
    assert_eq!(active_http_proxy_addr(), None);
    assert!(!rx.has_changed().unwrap() && *rx.borrow_and_update());

    publish_actual_tun(false);
    assert!(rx.has_changed().unwrap() && !*rx.borrow_and_update());

    set_active_http_proxy_addr(Some("127.0.0.1:7891".parse().unwrap()));
    publish_actual_system_proxy(true);
    assert!(*rx.borrow_and_update());
    crate::runtime::block(assert_addr_cleared_before_signal_false());
}
