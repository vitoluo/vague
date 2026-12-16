#[cfg(any(target_os = "windows", target_os = "linux"))]
use super::try_route_candidates_with_scope;
use super::{
    ActiveRouteTable, ListenerFailure, ListenerSignal, RouteSnapshot, RouteTable,
    initialize_snapshot_with, lock_available_state, refresh_on_route_changes_with,
    refresh_snapshot_consistently_with, socket_scope_interface,
};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use crate::platform::tun::Identity;
use route_manager::Route;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use route_manager::RouteKind;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[test]
fn route_snapshot_splits_families_and_preserves_order() {
    let v4_first = Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
    let v6_route = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128);
    let v4_last = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);

    let snapshot =
        RouteSnapshot::from_routes(vec![v4_first.clone(), v6_route.clone(), v4_last.clone()]);

    assert_eq!(snapshot.ipv4(), &[v4_first, v4_last]);
    assert_eq!(snapshot.ipv6(), &[v6_route]);
}

#[test]
fn selects_longest_matching_prefix_before_default() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let routes = vec![
        Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 0, 0)), 16).with_if_index(16),
        Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).with_if_index(24),
        Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).with_if_index(1),
    ];

    let interface = RouteTable::select_interface_from_routes(&routes, &destination, |route| {
        Ok(route.if_index().expect("测试路由应包含接口索引"))
    })
    .unwrap();

    assert_eq!(interface, 24);
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[test]
fn prefers_lower_metric_for_equal_prefixes() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let higher_metric = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .with_if_index(50)
        .with_metric(50);
    let lower_metric = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .with_if_index(5)
        .with_metric(5);
    let routes = vec![higher_metric, lower_metric];
    let mut attempted = Vec::new();

    let (interface, error) =
        try_route_candidates_with_scope(&routes, &destination, false, None, |route| {
            attempted.push(route.if_index().unwrap());
            Ok(route.if_index().unwrap())
        });

    assert_eq!(interface, Some(5));
    assert!(error.is_none());
    assert_eq!(attempted, vec![5]);
}

#[test]
fn skips_unavailable_target_route_then_uses_same_family_default() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let target = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).with_if_index(24);
    let default = Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).with_if_index(1);
    let routes = vec![target, default];
    let mut attempted = Vec::new();

    let interface = RouteTable::select_interface_from_routes(&routes, &destination, |route| {
        let index = route.if_index().unwrap();
        attempted.push(index);
        if index == 24 {
            Err(io::Error::new(io::ErrorKind::NotFound, "测试接口已消失"))
        } else {
            Ok(index)
        }
    })
    .unwrap();

    assert_eq!(interface, 1);
    assert_eq!(attempted, vec![24, 1]);
}

#[test]
fn does_not_select_a_route_from_another_address_family() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let routes = vec![Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).with_if_index(6)];
    let mut resolved = false;

    let error = RouteTable::select_interface_from_routes(&routes, &destination, |_| {
        resolved = true;
        Ok(6)
    })
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!resolved);
}

#[test]
fn socket_scope_selects_matching_link_local_and_ignores_unscoped_or_global() {
    let destination = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1234),
        443,
        0,
        22,
    ));
    let scoped_routes = vec![
        Route::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64).with_if_index(11),
        Route::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64).with_if_index(22),
    ];
    let interface =
        RouteTable::select_interface_from_socket_routes(&scoped_routes, destination, |route| {
            Ok(route.if_index().unwrap())
        })
        .unwrap();
    assert_eq!(interface, 22);

    let link_local = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        443,
        0,
        0,
    ));
    let global_with_scope = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        443,
        0,
        22,
    ));
    assert_eq!(socket_scope_interface(link_local), None);
    assert_eq!(socket_scope_interface(global_with_scope), None);

    let link_local_routes = vec![
        Route::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64).with_if_index(11),
    ];
    assert_eq!(
        RouteTable::select_interface_from_socket_routes(&link_local_routes, link_local, |route| {
            Ok(route.if_index().unwrap())
        })
        .unwrap(),
        11
    );
    let global_routes = vec![
        Route::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
            64,
        )
        .with_if_index(33),
    ];
    assert_eq!(
        RouteTable::select_interface_from_socket_routes(
            &global_routes,
            global_with_scope,
            |route| Ok(route.if_index().unwrap()),
        )
        .unwrap(),
        33
    );
}

#[test]
fn socket_scope_rejects_missing_or_unavailable_matching_route() {
    let missing_dest = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1234),
        443,
        0,
        33,
    ));
    let routes = vec![
        Route::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64).with_if_index(11),
        Route::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64).with_if_index(22),
        Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).with_if_index(11),
    ];
    let mut resolved = false;
    let not_found = RouteTable::select_interface_from_socket_routes(&routes, missing_dest, |_| {
        resolved = true;
        Ok(11)
    })
    .unwrap_err();
    assert_eq!(not_found.kind(), io::ErrorKind::NotFound);
    assert!(!resolved);

    let unavailable_dest = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1234),
        443,
        0,
        22,
    ));
    let unavailable =
        RouteTable::select_interface_from_socket_routes(&routes, unavailable_dest, |route| {
            if route.if_index() == Some(22) {
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "作用域接口不可用",
                ))
            } else {
                Ok(route.if_index().unwrap())
            }
        })
        .unwrap_err();
    assert_eq!(unavailable.kind(), io::ErrorKind::NotConnected);
    assert_eq!(unavailable.to_string(), "作用域接口不可用");
}

#[cfg(target_os = "windows")]
#[test]
fn windows_session_filter_uses_luid_and_legacy_index() {
    let identity = Identity {
        guid: 1,
        luid: 30,
        if_index: 3,
    };
    let current_luid = Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)
        .with_if_index(30)
        .with_luid(30);
    let legacy_index = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).with_if_index(3);
    let third_party_tun = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
        .with_if_index(4)
        .with_luid(40);

    let filtered = super::filter_session_routes(
        vec![current_luid, legacy_index, third_party_tun.clone()],
        &identity,
    );

    assert_eq!(filtered, vec![third_party_tun]);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_session_filter_uses_interface_index_and_preserves_third_party_routes() {
    #[cfg(target_os = "linux")]
    let identity = Identity {
        name: "tun0".to_owned(),
        if_index: 7,
    };
    #[cfg(target_os = "macos")]
    let identity = Identity {
        name: "utun7".to_owned(),
        if_index: 7,
    };

    let session_route = Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).with_if_index(7);
    let third_party_route = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128).with_if_index(12);

    let filtered =
        super::filter_session_routes(vec![session_route, third_party_route.clone()], &identity);

    assert_eq!(filtered, vec![third_party_route]);
}

#[cfg(target_os = "linux")]
#[test]
fn skips_source_specific_route_before_selecting_interface() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let source_specific = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .with_if_index(10)
        .with_metric(1)
        .with_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
    let regular = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .with_if_index(20)
        .with_metric(100);

    let interface = RouteTable::select_interface_from_routes(
        &[source_specific, regular],
        &destination,
        |route| Ok(route.if_index().unwrap()),
    )
    .unwrap();

    assert_eq!(interface, 20);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn skips_reject_route_before_selecting_same_family_default() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let reject = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .with_if_index(24)
        .with_kind(RouteKind::Unreachable);
    let default = Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).with_if_index(1);
    let mut attempted = Vec::new();

    let interface =
        RouteTable::select_interface_from_routes(&[reject, default], &destination, |route| {
            let index = route.if_index().unwrap();
            attempted.push(index);
            Ok(index)
        })
        .unwrap();

    assert_eq!(interface, 1);
    assert_eq!(attempted, vec![1]);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_equal_prefix_routes_keep_snapshot_order() {
    let destination = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let first = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).with_if_index(6);
    let second = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).with_if_index(9);

    let interface =
        RouteTable::select_interface_from_routes(&[first, second], &destination, |route| {
            Ok(route.if_index().unwrap())
        })
        .unwrap();

    assert_eq!(interface, 6);
}

#[test]
fn route_table_state_reports_device_and_listener_shutdowns() {
    let signal = ListenerSignal::new();
    let (shutdown_sender, device_shutdown) = watch::channel(false);
    shutdown_sender.send_replace(true);

    let error = lock_available_state(&signal, &device_shutdown)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(error.to_string(), "TUN 设备操作已取消");

    let signal = ListenerSignal::new();
    let (shutdown_sender, device_shutdown) = watch::channel(false);
    drop(shutdown_sender);
    let error = lock_available_state(&signal, &device_shutdown)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(error.to_string(), "TUN 设备操作已取消");

    let signal = ListenerSignal::new();
    let listener_error = io::Error::new(io::ErrorKind::PermissionDenied, "测试监听失败");
    signal.state.lock().unwrap().failure = Some(ListenerFailure::from(&listener_error));
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let error = lock_available_state(&signal, &device_shutdown)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("测试监听失败"));

    let signal = ListenerSignal::new();
    signal.state.lock().unwrap().stopping = true;
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let error = lock_available_state(&signal, &device_shutdown)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn initialization_retries_when_a_route_change_arrives_during_read() {
    let signal = ListenerSignal::new();
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let snapshot_store = RwLock::new(Arc::new(test_snapshot(0)));
    let mut reads = 0;

    let (version_tx, _) = watch::channel(0);
    let generation = initialize_snapshot_with(
        &signal,
        &device_shutdown,
        &snapshot_store,
        Some(&version_tx),
        || {
            reads += 1;
            if reads == 1 {
                signal.state.lock().unwrap().generation += 1;
                signal.changed.notify_all();
            }
            Ok(test_snapshot(reads))
        },
    )
    .unwrap();

    assert_eq!(generation, 1);
    assert_eq!(reads, 2);
    assert_eq!(published_interface(&snapshot_store), 2);
    assert_eq!(*version_tx.borrow(), 1);
}

#[test]
fn failed_initialization_keeps_the_published_snapshot() {
    let signal = ListenerSignal::new();
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let original = Arc::new(test_snapshot(77));
    let snapshot_store = RwLock::new(Arc::clone(&original));

    let error = initialize_snapshot_with(&signal, &device_shutdown, &snapshot_store, None, || {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "测试读取失败",
        ))
    })
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(Arc::ptr_eq(&original, &snapshot_store.read().unwrap()));
}

#[test]
fn manual_refresh_handles_listener_failure_before_and_during_read() {
    let signal = ListenerSignal::new();
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let listener_error = io::Error::new(io::ErrorKind::PermissionDenied, "测试监听失败");
    signal.state.lock().unwrap().failure = Some(ListenerFailure::from(&listener_error));
    let original = Arc::new(test_snapshot(77));
    let snapshot_store = RwLock::new(Arc::clone(&original));
    let mut read_called = false;
    let pre_err = refresh_snapshot_consistently_with(
        &signal,
        &device_shutdown,
        &snapshot_store,
        None,
        || {
            read_called = true;
            Ok(test_snapshot(88))
        },
    )
    .unwrap_err();
    assert_eq!(pre_err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!read_called);
    assert!(Arc::ptr_eq(&original, &snapshot_store.read().unwrap()));

    let mid_signal = ListenerSignal::new();
    let mid_err = refresh_snapshot_consistently_with(
        &mid_signal,
        &device_shutdown,
        &snapshot_store,
        None,
        || {
            let err = io::Error::new(io::ErrorKind::PermissionDenied, "测试监听失败");
            mid_signal.state.lock().unwrap().failure = Some(ListenerFailure::from(&err));
            Ok(test_snapshot(88))
        },
    )
    .unwrap_err();
    assert_eq!(mid_err.kind(), io::ErrorKind::PermissionDenied);
    assert!(mid_err.to_string().contains("测试监听失败"));
    assert!(Arc::ptr_eq(&original, &snapshot_store.read().unwrap()));
}

#[test]
fn manual_refresh_handles_closed_device_before_and_during_read() {
    let signal = ListenerSignal::new();
    let (shutdown_sender, device_shutdown) = watch::channel(false);
    shutdown_sender.send_replace(true);
    let original = Arc::new(test_snapshot(77));
    let snapshot_store = RwLock::new(Arc::clone(&original));
    let mut read_called = false;
    let pre_err = refresh_snapshot_consistently_with(
        &signal,
        &device_shutdown,
        &snapshot_store,
        None,
        || {
            read_called = true;
            Ok(test_snapshot(88))
        },
    )
    .unwrap_err();
    assert_eq!(pre_err.kind(), io::ErrorKind::Interrupted);
    assert!(!read_called);
    assert!(Arc::ptr_eq(&original, &snapshot_store.read().unwrap()));

    let (mid_shutdown_sender, mid_device_shutdown) = watch::channel(false);
    let (version_tx, _) = watch::channel(0);
    let mid_err = refresh_snapshot_consistently_with(
        &signal,
        &mid_device_shutdown,
        &snapshot_store,
        Some(&version_tx),
        || {
            mid_shutdown_sender.send_replace(true);
            Ok(test_snapshot(88))
        },
    )
    .unwrap_err();
    assert_eq!(mid_err.kind(), io::ErrorKind::Interrupted);
    assert_eq!(mid_err.to_string(), "TUN 设备操作已取消");
    assert!(Arc::ptr_eq(&original, &snapshot_store.read().unwrap()));
    assert_eq!(*version_tx.borrow(), 0);

    let active_signal = ListenerSignal::new();
    let (_active_tx, active_shutdown) = watch::channel(false);
    refresh_snapshot_consistently_with(
        &active_signal,
        &active_shutdown,
        &snapshot_store,
        Some(&version_tx),
        || Ok(test_snapshot(99)),
    )
    .unwrap();
    assert_eq!(published_interface(&snapshot_store), 99);
    assert_eq!(*version_tx.borrow(), 1);
}

#[test]
fn refresh_worker_discards_stale_generation_and_closed_device_reads() {
    let signal = Arc::new(ListenerSignal::new());
    let (_shutdown_sender, device_shutdown) = watch::channel(false);
    let snapshot_store = Arc::new(RwLock::new(Arc::new(test_snapshot(0))));
    let (version_tx, _) = watch::channel(0);
    let version = Arc::new(version_tx);
    let worker_signal = Arc::clone(&signal);
    let worker_store = Arc::clone(&snapshot_store);
    let worker_version = Arc::clone(&version);
    let (read_started_tx, read_started_rx) = std::sync::mpsc::channel();
    let (continue_first_read_tx, continue_first_read_rx) = std::sync::mpsc::channel();
    let mut reads = 0;

    let worker = std::thread::spawn(move || {
        refresh_on_route_changes_with(
            worker_store,
            Some(worker_version),
            worker_signal,
            0,
            device_shutdown,
            || {
                reads += 1;
                if reads == 1 {
                    read_started_tx.send(()).unwrap();
                    continue_first_read_rx.recv().unwrap();
                }
                Ok(test_snapshot(reads))
            },
        );
    });

    signal.state.lock().unwrap().generation = 1;
    signal.changed.notify_all();
    read_started_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    signal.state.lock().unwrap().generation = 3;
    signal.changed.notify_all();
    continue_first_read_tx.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while *version.borrow() != 1 {
        assert!(Instant::now() < deadline, "刷新任务没有发布最新代次的快照");
        std::thread::yield_now();
    }
    assert_eq!(published_interface(&snapshot_store), 2);
    assert_eq!(*version.borrow(), 1);
    signal.state.lock().unwrap().stopping = true;
    signal.changed.notify_all();
    worker.join().unwrap();

    let closed_signal = Arc::new(ListenerSignal::new());
    let original = Arc::new(test_snapshot(77));
    let closed_store = Arc::new(RwLock::new(Arc::clone(&original)));
    let (shutdown_sender, closed_device_shutdown) = watch::channel(false);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (continue_tx, continue_rx) = std::sync::mpsc::channel();
    let worker_signal = Arc::clone(&closed_signal);
    let worker_store = Arc::clone(&closed_store);
    let closed_worker = std::thread::spawn(move || {
        refresh_on_route_changes_with(
            worker_store,
            None,
            worker_signal,
            0,
            closed_device_shutdown,
            || {
                started_tx.send(()).unwrap();
                continue_rx.recv().unwrap();
                Ok(test_snapshot(88))
            },
        );
    });
    closed_signal.state.lock().unwrap().generation = 1;
    closed_signal.changed.notify_all();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    shutdown_sender.send_replace(true);
    continue_tx.send(()).unwrap();
    closed_worker.join().unwrap();
    assert!(Arc::ptr_eq(&original, &closed_store.read().unwrap()));
}

#[tokio::test]
async fn active_route_table_bumps_generation_on_toggle_and_bump() {
    let active = ActiveRouteTable::new();
    assert!(active.load().is_none());
    assert_eq!(active.generation(), 0);

    let mut rx = active.subscribe_generation();
    active.set(None);
    rx.changed().await.unwrap();
    assert_eq!(*rx.borrow(), 1);
    assert_eq!(active.generation(), 1);

    active.bump_generation();
    rx.changed().await.unwrap();
    assert_eq!(*rx.borrow(), 2);
}

fn test_snapshot(interface_index: u32) -> RouteSnapshot {
    RouteSnapshot::from_routes(vec![
        Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).with_if_index(interface_index),
    ])
}

fn published_interface(snapshot_store: &RwLock<Arc<RouteSnapshot>>) -> u32 {
    snapshot_store.read().unwrap().ipv4()[0].if_index().unwrap()
}
