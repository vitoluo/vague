use super::live_snapshot::stop_core_flows_with_callbacks;
use super::resources::{
    build_connection_reset_filter, cleanup_four_resources, combine_cleanup_results,
    unpack_route_shutdown_result,
};
use super::*;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::timeout;
use vague_core::tun::TunCoreFlowControl;
use vague_ipc::SsProxySnapshot;
use crate::daemon::types::DataPlaneEntry;

mod harness {
    use super::*;
    use tokio::sync::oneshot;

    fn start_shutdown_work<R, C>(
        service_shutdown: watch::Sender<bool>,
        stop_io: impl FnOnce() + Send + 'static,
        start_route_shutdown: impl FnOnce() -> R,
        start_resource_cleanup: impl FnOnce() -> C,
    ) -> (JoinHandle<()>, JoinHandle<()>, R, C) {
        let service_shutdown = tokio::task::spawn_blocking(move || {
            service_shutdown.send_replace(true);
        });
        let io_shutdown = tokio::task::spawn_blocking(stop_io);
        (
            service_shutdown,
            io_shutdown,
            start_route_shutdown(),
            start_resource_cleanup(),
        )
    }

    fn unpack_signal_result(result: Result<(), JoinError>, name: &str) -> io::Result<()> {
        result.map_err(|error| io::Error::other(format!("{name}线程失败：{error}")))
    }

    pub struct ShutdownTestHarness {
        pub runner_waiting: oneshot::Receiver<()>,
        pub service_shutdown: watch::Receiver<bool>,
        pub service_cleanup_started: oneshot::Receiver<()>,
        pub io_stop_started: oneshot::Receiver<()>,
        pub route_request_started: oneshot::Receiver<()>,
        pub takeover_cleanup_started: oneshot::Receiver<()>,
        pub dns_cleanup_started: oneshot::Receiver<()>,
        pub route_view_cleanup_started: oneshot::Receiver<()>,
        pub device_close_started: oneshot::Receiver<()>,
        pub release_io_stop: std::sync::mpsc::Sender<()>,
        pub release_service_cleanup: oneshot::Sender<()>,
        pub release_takeover_cleanup: std::sync::mpsc::Sender<()>,
        pub release_device_close: oneshot::Sender<()>,
    }

    struct ShutdownSignals {
        service_shutdown_tx: watch::Sender<bool>,
        service_shutdown_rx: watch::Receiver<bool>,
        service_cleanup_started_tx: oneshot::Sender<()>,
        release_service_cleanup_rx: oneshot::Receiver<()>,
        io_stop_started_tx: oneshot::Sender<()>,
        release_io_stop_rx: std::sync::mpsc::Receiver<()>,
        route_request_started_tx: oneshot::Sender<()>,
        takeover_cleanup_started_tx: oneshot::Sender<()>,
        dns_cleanup_started_tx: oneshot::Sender<()>,
        route_view_cleanup_started_tx: oneshot::Sender<()>,
        release_takeover_cleanup_rx: std::sync::mpsc::Receiver<()>,
        device_close_started_tx: oneshot::Sender<()>,
        release_device_close_rx: oneshot::Receiver<()>,
    }

    fn build_shutdown_signals() -> (oneshot::Sender<()>, ShutdownSignals, ShutdownTestHarness) {
        let (runner_waiting_tx, runner_waiting) = oneshot::channel();
        let (service_shutdown_tx, service_shutdown_rx) = watch::channel(false);
        let (service_cleanup_started_tx, service_cleanup_started) = oneshot::channel();
        let (release_service_cleanup, release_service_cleanup_rx) = oneshot::channel();
        let (io_stop_started_tx, io_stop_started) = oneshot::channel();
        let (release_io_stop, release_io_stop_rx) = std::sync::mpsc::channel();
        let (route_request_started_tx, route_request_started) = oneshot::channel();
        let (takeover_cleanup_started_tx, takeover_cleanup_started) = oneshot::channel();
        let (dns_cleanup_started_tx, dns_cleanup_started) = oneshot::channel();
        let (route_view_cleanup_started_tx, route_view_cleanup_started) = oneshot::channel();
        let (release_takeover_cleanup, release_takeover_cleanup_rx) = std::sync::mpsc::channel();
        let (device_close_started_tx, device_close_started) = oneshot::channel();
        let (release_device_close, release_device_close_rx) = oneshot::channel();
        let harness = ShutdownTestHarness {
            runner_waiting,
            service_shutdown: service_shutdown_rx.clone(),
            service_cleanup_started,
            io_stop_started,
            route_request_started,
            takeover_cleanup_started,
            dns_cleanup_started,
            route_view_cleanup_started,
            device_close_started,
            release_io_stop,
            release_service_cleanup,
            release_takeover_cleanup,
            release_device_close,
        };
        let signals = ShutdownSignals {
            service_shutdown_tx,
            service_shutdown_rx,
            service_cleanup_started_tx,
            release_service_cleanup_rx,
            io_stop_started_tx,
            release_io_stop_rx,
            route_request_started_tx,
            takeover_cleanup_started_tx,
            dns_cleanup_started_tx,
            route_view_cleanup_started_tx,
            release_takeover_cleanup_rx,
            device_close_started_tx,
            release_device_close_rx,
        };
        (runner_waiting_tx, signals, harness)
    }

    fn spawn_resource_cleanup(
        takeover_tx: oneshot::Sender<()>,
        takeover_rx: std::sync::mpsc::Receiver<()>,
        dns_tx: oneshot::Sender<()>,
        route_view_tx: oneshot::Sender<()>,
    ) -> JoinHandle<io::Result<()>> {
        tokio::task::spawn_blocking(move || {
            let (mut takeover, mut dns, mut view) = (Some(()), Some(()), Some(()));
            let mut sys_dns: Option<()> = None;
            cleanup_four_resources(
                &mut takeover,
                move |_| {
                    let _ = takeover_tx.send(());
                    takeover_rx
                        .recv()
                        .map_err(|_| io::Error::other("测试接管路由清理释放信号已关闭"))?;
                    Err(io::Error::other("注入接管路由清理失败"))
                },
                &mut dns,
                move |_| {
                    let _ = dns_tx.send(());
                    Ok(())
                },
                &mut view,
                move |res| {
                    let _ = route_view_tx.send(());
                    *res = None;
                    Ok(())
                },
                &mut sys_dns,
                |_: &mut Option<()>| Ok(()),
            )
        })
    }

    async fn run_shutdown_sequence(s: ShutdownSignals) -> Result<(), ModuleFailure> {
        let ShutdownSignals {
            service_shutdown_tx, mut service_shutdown_rx, service_cleanup_started_tx,
            release_service_cleanup_rx, io_stop_started_tx, release_io_stop_rx, route_request_started_tx,
            takeover_cleanup_started_tx, dns_cleanup_started_tx, route_view_cleanup_started_tx,
            release_takeover_cleanup_rx, device_close_started_tx, release_device_close_rx,
        } = s;
        let (svc_task, io_task, route_task, cleanup_task) = start_shutdown_work(
            service_shutdown_tx,
            move || { let _ = io_stop_started_tx.send(()); release_io_stop_rx.recv().expect("测试 I/O 停止释放信号已关闭"); },
            move || tokio::task::spawn_blocking(move || { let _ = route_request_started_tx.send(()); Ok(()) }),
            move || spawn_resource_cleanup(takeover_cleanup_started_tx, release_takeover_cleanup_rx, dns_cleanup_started_tx, route_view_cleanup_started_tx),
        );
        let svc_cleanup = async move {
            wait_for_shutdown(&mut service_shutdown_rx).await;
            let _ = service_cleanup_started_tx.send(());
            release_service_cleanup_rx.await.map_err(|_| io::Error::other("测试服务清理释放信号已关闭"))
        };
        let dev_close = async move {
            let _ = device_close_started_tx.send(());
            release_device_close_rx.await.map_err(|_| io::Error::other("测试设备关闭释放信号已关闭"))
        };
        let (close_res, svc_cleanup_res, svc_res, io_res, route_res, cleanup_res) =
            tokio::join!(dev_close, svc_cleanup, svc_task, io_task, route_task, cleanup_task);
        let cleanup_res = cleanup_res.map_err(|e| ModuleFailure::shutdown(io::Error::other(format!("测试资源清理任务失败：{e}"))))?;
        let merged = [
            close_res, svc_cleanup_res, unpack_signal_result(svc_res, "测试服务停止信号"),
            unpack_signal_result(io_res, "测试 TUN I/O 停止信号"), unpack_route_shutdown_result(route_res), cleanup_res,
        ].into_iter().fold(Ok(()), combine_cleanup_results);
        merged.map_err(ModuleFailure::shutdown)
    }

    pub fn shutdown_test_runner() -> (ModuleRunner, ShutdownTestHarness) {
        let (runner_waiting_tx, signals, harness) = build_shutdown_signals();
        let runner: ModuleRunner = Box::new(move |_, mut shutdown, _, _| {
            Box::pin(async move {
                let _ = runner_waiting_tx.send(());
                wait_for_shutdown(&mut shutdown).await;
                run_shutdown_sequence(signals).await
            })
        });
        (runner, harness)
    }
}

pub(crate) use harness::{ShutdownTestHarness, shutdown_test_runner};

#[derive(Clone)]
struct CleanupProbe {
    calls: Arc<AtomicUsize>,
    fail: bool,
}

impl CleanupProbe {
    fn cleanup(&mut self) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail {
            Err(io::Error::other("注入的清理错误"))
        } else {
            Ok(())
        }
    }
}

type BlockedCleanupHandle = JoinHandle<(Option<CleanupProbe>, Option<CleanupProbe>, Option<CleanupProbe>, io::Result<()>)>;

fn spawn_blocked_cleanup(
    route_calls: Arc<AtomicUsize>,
    filter_calls: Arc<AtomicUsize>,
    table_calls: Arc<AtomicUsize>,
) -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
    BlockedCleanupHandle,
) {
    let (route_tx, route_rx) = std::sync::mpsc::channel();
    let (filter_tx, filter_rx) = std::sync::mpsc::channel();
    let (table_tx, table_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let handle = tokio::task::spawn_blocking(move || {
        let mut route = Some(CleanupProbe { calls: route_calls, fail: true });
        let mut filter = Some(CleanupProbe { calls: filter_calls, fail: false });
        let mut table = Some(CleanupProbe { calls: table_calls, fail: false });
        let mut system_dns: Option<()> = None;
        let result = cleanup_four_resources(
            &mut route,
            move |res| {
                route_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                res.cleanup()
            },
            &mut filter,
            move |res| {
                filter_tx.send(()).unwrap();
                res.cleanup()
            },
            &mut table,
            move |table_res| {
                let Some(res) = table_res.as_mut() else { return Ok(()); };
                table_tx.send(()).unwrap();
                res.cleanup()?;
                *table_res = None;
                Ok(())
            },
            &mut system_dns,
            |_| Ok(()),
        );
        (route, filter, table, result)
    });
    (route_rx, filter_rx, table_rx, release_tx, handle)
}

#[tokio::test]
async fn cleanup_starts_all_resources_while_one_cleanup_is_blocked() {
    let route_calls = Arc::new(AtomicUsize::new(0));
    let filter_calls = Arc::new(AtomicUsize::new(0));
    let table_calls = Arc::new(AtomicUsize::new(0));
    let (route_rx, filter_rx, table_rx, release_tx, cleanup) = spawn_blocked_cleanup(
        Arc::clone(&route_calls),
        Arc::clone(&filter_calls),
        Arc::clone(&table_calls),
    );

    route_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    filter_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    table_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    release_tx.send(()).unwrap();

    let (mut route, filter, table, result) = timeout(Duration::from_secs(1), cleanup).await.unwrap().unwrap();
    assert!(result.unwrap_err().to_string().contains("注入的清理错误"));
    assert!(route.is_some() && filter.is_none() && table.is_none());

    route.as_mut().unwrap().fail = false;
    let (mut no_filter, mut no_table) = (None::<CleanupProbe>, None::<CleanupProbe>);
    let mut no_dns: Option<CleanupProbe> = None;
    cleanup_four_resources(
        &mut route, CleanupProbe::cleanup, &mut no_filter, |_| Ok(()), &mut no_table, |_| Ok(()), &mut no_dns, |_: &mut Option<CleanupProbe>| Ok(()),
    )
    .unwrap();
    assert!(route.is_none());
    assert_eq!(route_calls.load(Ordering::Relaxed), 2);
}

fn sample_tun_snapshot(
    clash_executable: String,
    endpoint: SocketAddr,
    user_psks: BTreeMap<String, String>,
) -> DataPlaneSnapshot {
    DataPlaneSnapshot {
        system_proxy_enabled: false,
        tun_enabled: true,
        ss_proxy: SsProxySnapshot {
            endpoint,
            password: "test-ss-password".to_owned(),
            user_psks,
        },
        clash_executable,
        probe_group_name: None,
    }
}

#[tokio::test]
async fn core_unavailable_clears_tun_ready_without_mutating_snapshot_inputs() {
    let executable = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    let snapshot = Arc::new(sample_tun_snapshot(
        executable,
        "127.0.0.1:8388".parse().unwrap(),
        BTreeMap::from([("GLOBAL".to_owned(), "test-user-psk".to_owned())]),
    ));
    let core_control = TunCoreFlowControl::new(ss_proxy_config(&snapshot));
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let acknowledgement = Arc::new(AtomicU64::new(0));
    let (ready_clear, ack_record) = (Arc::clone(&ready), Arc::clone(&acknowledgement));

    stop_core_flows_with_callbacks(
        &core_control,
        7,
        move || ready_clear.store(false, Ordering::SeqCst),
        move |entry, applied_revision| {
            assert!(matches!(entry, DataPlaneEntry::Tun));
            ack_record.store(applied_revision, Ordering::SeqCst);
        },
    )
    .await
    .unwrap();
    assert!(!ready.load(Ordering::SeqCst));
    assert_eq!(acknowledgement.load(Ordering::SeqCst), 7);
}

#[test]
fn connection_reset_filter_excludes_self_clash_proxy_and_exclude_addresses() {
    let clash_path = if cfg!(windows) { r"C:\Apps\mihomo.exe" } else { "/opt/vague/mihomo" };
    let snapshot = sample_tun_snapshot(
        clash_path.to_owned(),
        "203.0.113.50:8388".parse().unwrap(),
        BTreeMap::new(),
    );
    let mut cfg = ProxyConfig::default();
    cfg.tun.exclude_address = vec!["10.20.0.0/16".to_owned(), "fd00::/8".to_owned()];
    let exclusions = super::parse_network_exclusions(&cfg.tun.exclude_address).unwrap();
    let filter = build_connection_reset_filter(
        &snapshot,
        &exclusions,
        (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
    );
    let (local, public) = (std::net::Ipv4Addr::new(192, 168, 1, 20), std::net::Ipv4Addr::new(1, 1, 1, 1));

    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, public, std::process::id(), None, &filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, public, 99999, Some(Path::new(clash_path)), &filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, std::net::Ipv4Addr::new(203, 0, 113, 50), 99999, None, &filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, std::net::Ipv4Addr::new(10, 20, 1, 2), 99999, None, &filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(std::net::Ipv4Addr::new(198, 18, 0, 1), public, 99999, None, &filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, std::net::Ipv4Addr::new(198, 19, 1, 2), 99999, None, &filter));
    assert!(vague_platform::connection_reset::should_reset_ipv4_tcp(local, public, 99999, None, &filter));

    let custom_filter = build_connection_reset_filter(
        &snapshot,
        &exclusions,
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
    );
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(std::net::Ipv4Addr::new(100, 64, 0, 1), public, 99999, None, &custom_filter));
    assert!(!vague_platform::connection_reset::should_reset_ipv4_tcp(local, std::net::Ipv4Addr::new(100, 64, 5, 2), 99999, None, &custom_filter));
    assert!(vague_platform::connection_reset::should_reset_ipv4_tcp(std::net::Ipv4Addr::new(198, 18, 0, 1), public, 99999, None, &custom_filter));

    let same_exe = snapshot.clone();
    assert!(!needs_tun_restart(&snapshot, &same_exe));
    let mut other_exe = snapshot.clone();
    other_exe.clash_executable = format!("{clash_path}.alt");
    assert!(needs_tun_restart(&snapshot, &other_exe));
}
