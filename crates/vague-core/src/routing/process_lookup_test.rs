use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;

use tokio::sync::mpsc as tokio_mpsc;

use super::*;

struct FakeBackend {
    responses: Mutex<HashMap<SocketQuery, Option<ProcessIdentity>>>,
    calls: Mutex<Vec<Vec<SocketQuery>>>,
    fail_error: Mutex<Option<io::ErrorKind>>,
    first_gate: Mutex<Option<Arc<BlockingGate>>>,
}

struct BlockingGate {
    started: tokio_mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl FakeBackend {
    fn new() -> Self {
        Self {
            responses: Mutex::new(HashMap::new()),
            calls: Mutex::new(Vec::new()),
            fail_error: Mutex::new(None),
            first_gate: Mutex::new(None),
        }
    }

    fn set_identity(&self, query: SocketQuery, pid: u32, name: &str, path: Option<&str>) {
        self.responses.lock().unwrap().insert(
            query,
            Some(ProcessIdentity {
                pid,
                name: name.to_owned(),
                path: path.map(str::to_owned),
            }),
        );
    }

    fn set_error(&self, kind: io::ErrorKind) {
        *self.fail_error.lock().unwrap() = Some(kind);
    }

    fn block_first_call(&self) -> (std_mpsc::Sender<()>, tokio_mpsc::UnboundedReceiver<()>) {
        let (started, receiver) = tokio_mpsc::unbounded_channel();
        let (release, release_receiver) = std_mpsc::channel();
        *self.first_gate.lock().unwrap() = Some(Arc::new(BlockingGate {
            started,
            release: Mutex::new(release_receiver),
        }));
        (release, receiver)
    }

    fn calls(&self) -> Vec<Vec<SocketQuery>> {
        self.calls.lock().unwrap().clone()
    }
}

impl ProcessLookupBackend for FakeBackend {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>> {
        self.calls.lock().unwrap().push(queries.to_vec());
        let gate = self.first_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            let _ = gate.started.send(());
            let _ = gate.release.lock().unwrap().recv();
        }
        if let Some(kind) = self.fail_error.lock().unwrap().take() {
            return Err(io::Error::new(kind, "受控批量查询失败"));
        }
        let responses = self.responses.lock().unwrap();
        Ok(queries
            .iter()
            .map(|query| responses.get(query).cloned().flatten())
            .collect())
    }
}

#[tokio::test]
async fn batch_lookup_returns_full_name_and_path_and_unknown_for_missing() {
    let backend = Arc::new(FakeBackend::new());
    let tcp_ep = tcp_endpoints("192.0.2.10:41234", "198.51.100.8:443");
    let udp_ep = FlowEndpoints::from_udp(address("192.0.2.10:53000"), address("203.0.113.53:53"));
    let miss_ep = tcp_endpoints("192.0.2.10:41235", "198.51.100.8:443");

    backend.set_identity(
        SocketQuery::tcp(tcp_ep.source, tcp_ep.destination),
        101,
        "client.exe",
        Some(r"C:\Apps\client.exe"),
    );
    backend.set_identity(
        SocketQuery::udp(udp_ep.source),
        102,
        "dns-resolver",
        Some("/usr/local/bin/dns-resolver"),
    );

    let coordinator = ProcessLookupCoordinator::with_backend(backend.clone());
    let w1 = coordinator.submit_process(tcp_ep).unwrap();
    let w2 = coordinator.submit_process(udp_ep).unwrap();
    let w3 = coordinator.submit_process(miss_ep).unwrap();

    assert_eq!(
        w1.wait().await.unwrap(),
        found("client.exe", Some(r"C:\Apps\client.exe"))
    );
    assert_eq!(
        w2.wait().await.unwrap(),
        found("dns-resolver", Some("/usr/local/bin/dns-resolver"))
    );
    assert_eq!(w3.wait().await.unwrap(), ProcessLookupResult::Unknown);
    assert_eq!(backend.calls().len(), 1);
    assert_eq!(backend.calls()[0].len(), 3);
    coordinator.shutdown().await.unwrap();
}

#[tokio::test]
async fn canonicalizes_ipv4_mapped_ipv6_endpoints_before_backend() {
    let backend = Arc::new(FakeBackend::new());
    let mapped_tcp = FlowEndpoints::from_tcp(
        address("[::ffff:127.0.0.1]:41234"),
        address("[::ffff:127.0.0.1]:7890"),
    );
    let mapped_udp = FlowEndpoints::from_udp(
        address("[::ffff:127.0.0.1]:53000"),
        address("[::ffff:127.0.0.1]:53"),
    );

    let v4_tcp_query = SocketQuery::tcp(address("127.0.0.1:41234"), address("127.0.0.1:7890"));
    let v4_udp_query = SocketQuery::udp(address("127.0.0.1:53000"));
    backend.set_identity(v4_tcp_query, 10, "curl", Some("/usr/bin/curl"));
    backend.set_identity(v4_udp_query, 11, "dns", Some("/usr/bin/dns"));

    let coordinator = ProcessLookupCoordinator::with_backend(backend.clone());
    assert_eq!(
        coordinator.lookup_process(mapped_tcp).await.unwrap(),
        found("curl", Some("/usr/bin/curl"))
    );
    assert_eq!(
        coordinator.lookup_process(mapped_udp).await.unwrap(),
        found("dns", Some("/usr/bin/dns"))
    );
    assert_eq!(
        backend.calls(),
        vec![vec![v4_tcp_query], vec![v4_udp_query]]
    );
    coordinator.shutdown().await.unwrap();
}

#[tokio::test]
async fn preserves_none_path_on_degraded_identity_and_maps_invalid_names_or_errors_to_unknown() {
    let backend = Arc::new(FakeBackend::new());
    let degraded_ep = tcp_endpoints("192.0.2.10:12000", "198.51.100.8:443");
    backend.set_identity(
        SocketQuery::tcp(degraded_ep.source, degraded_ep.destination),
        1,
        "truncated-proc",
        None,
    );

    let invalid_names = ["", "   ", "Unknown", "uNkNoWn", "damaged\u{fffd}.exe"];
    for (idx, name) in invalid_names.iter().enumerate() {
        let ep = tcp_endpoints(&format!("192.0.2.10:{}", 12100 + idx), "198.51.100.8:443");
        backend.set_identity(
            SocketQuery::tcp(ep.source, ep.destination),
            (idx + 10) as u32,
            name,
            Some("/usr/bin/ignored"),
        );
    }

    let coordinator = ProcessLookupCoordinator::with_backend(backend.clone());
    assert_eq!(
        coordinator.lookup_process(degraded_ep).await.unwrap(),
        found("truncated-proc", None)
    );

    for idx in 0..invalid_names.len() {
        let ep = tcp_endpoints(&format!("192.0.2.10:{}", 12100 + idx), "198.51.100.8:443");
        assert_eq!(
            coordinator.lookup_process(ep).await.unwrap(),
            ProcessLookupResult::Unknown
        );
    }

    backend.set_error(io::ErrorKind::PermissionDenied);
    assert_eq!(
        coordinator.lookup_process(degraded_ep).await.unwrap(),
        ProcessLookupResult::Unknown
    );
    coordinator.shutdown().await.unwrap();
}

#[tokio::test]
async fn single_request_cancellation_does_not_affect_batch_and_all_cancelled_skips_backend() {
    let backend = Arc::new(FakeBackend::new());
    let (release, mut started) = backend.block_first_call();
    let keep_ep = tcp_endpoints("192.0.2.10:19001", "198.51.100.8:443");
    let cancel_in_batch = tcp_endpoints("192.0.2.10:19002", "198.51.100.8:443");
    let cancel_only_batch = tcp_endpoints("192.0.2.10:19003", "198.51.100.8:443");

    backend.set_identity(
        SocketQuery::tcp(keep_ep.source, keep_ep.destination),
        30,
        "keep.exe",
        Some(r"C:\Apps\keep.exe"),
    );

    let coordinator = ProcessLookupCoordinator::with_backend(backend.clone());
    let keep_w = coordinator.submit_process(keep_ep).unwrap();
    let cancel_w1 = coordinator.submit_process(cancel_in_batch).unwrap();
    started.recv().await.unwrap();
    drop(cancel_w1);

    // 工作线程在途期间，再提交一个立刻被取消的请求组成第二批；整批全取消应跳过后端调用。
    let cancel_w2 = coordinator.submit_process(cancel_only_batch).unwrap();
    drop(cancel_w2);

    release.send(()).unwrap();
    assert_eq!(
        keep_w.wait().await.unwrap(),
        found("keep.exe", Some(r"C:\Apps\keep.exe"))
    );
    coordinator.shutdown().await.unwrap();
    assert_eq!(backend.calls().len(), 1);
}

#[tokio::test]
async fn concurrent_shutdown_clones_wait_for_blocking_work_and_cancel_queued_requests() {
    let backend = Arc::new(FakeBackend::new());
    let (release, mut started) = backend.block_first_call();
    let endpoints = tcp_endpoints("192.0.2.10:22001", "198.51.100.8:443");
    backend.set_identity(
        SocketQuery::tcp(endpoints.source, endpoints.destination),
        33,
        "app.exe",
        Some(r"C:\Apps\app.exe"),
    );

    let coordinator = ProcessLookupCoordinator::with_backend(backend.clone());
    let first_waiter = coordinator.submit_process(endpoints).unwrap();
    started.recv().await.unwrap();
    let queued_waiter = coordinator.submit_process(endpoints).unwrap();
    let first_clone = coordinator.clone();
    let second_clone = coordinator.clone();
    let first_shutdown = first_clone.shutdown();
    let second_shutdown = second_clone.shutdown();
    tokio::pin!(first_shutdown, second_shutdown);

    let queued_result = tokio::select! {
        result = queued_waiter.wait() => result,
        _ = &mut first_shutdown => panic!("阻塞查询完成前关闭流程已返回"),
        _ = &mut second_shutdown => panic!("工作线程完成前并发关闭流程已返回"),
    };

    assert_eq!(queued_result, Err(LookupCancelled));
    assert!(coordinator.submit_process(endpoints).is_err());
    release.send(()).unwrap();
    assert_eq!(
        first_waiter.wait().await.unwrap(),
        found("app.exe", Some(r"C:\Apps\app.exe"))
    );
    let (first_result, second_result) = tokio::join!(first_shutdown, second_shutdown);
    first_result.unwrap();
    second_result.unwrap();
    assert_eq!(backend.calls().len(), 1);
}

fn tcp_endpoints(source: &str, destination: &str) -> FlowEndpoints {
    FlowEndpoints::from_tcp(address(source), address(destination))
}

fn address(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn found(name: &str, path: Option<&str>) -> ProcessLookupResult {
    ProcessLookupResult::Found(ProcessInfo {
        name: name.to_owned(),
        path: path.map(str::to_owned),
    })
}
