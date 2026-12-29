use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

use super::test_support::{
    CountingProcessBackend, FailingDomainResolver, StubDomainResolver, build_test_pipeline,
    temp_data_dir,
};
use super::*;
use crate::routing::RoutingMode;

#[test]
fn disables_lan_binding_without_clearing_saved_address() {
    let settings = ProxyListenerConfig {
        allow_lan: false,
        bind_address: "*".to_string(),
        ..ProxyListenerConfig::default()
    };
    assert_eq!(
        vague_rule::proxy_config::parse_bind_address(settings.allow_lan, &settings.bind_address),
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(system_proxy_host(&settings).unwrap(), "127.0.0.1");
    assert_eq!(settings.bind_address, "*");
}

#[test]
fn wildcard_binding_uses_loopback_system_proxy_host() {
    for address in ["*", "0.0.0.0", "::"] {
        let settings = ProxyListenerConfig {
            allow_lan: true,
            bind_address: address.to_string(),
            ..ProxyListenerConfig::default()
        };
        assert!(
            vague_rule::proxy_config::parse_bind_address(settings.allow_lan, &settings.bind_address)
                .unwrap()
                .is_unspecified()
        );
        assert_eq!(system_proxy_host(&settings).unwrap(), "127.0.0.1");
    }
}

#[test]
fn rejects_invalid_listener_addresses() {
    let settings = ProxyListenerConfig {
        allow_lan: true,
        bind_address: "proxy.local".to_string(),
        ..ProxyListenerConfig::default()
    };
    assert!(vague_rule::proxy_config::parse_bind_address(settings.allow_lan, &settings.bind_address).is_err());
    assert!(system_proxy_host(&settings).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn wildcard_tcp_binds_same_port_for_ipv4_and_ipv6_loopback() {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);

    let tcp_listeners = bind_tcp(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port).await.unwrap();
    assert!(!tcp_listeners.is_empty());
    let conns_per_listener = if tcp_listeners.len() == 1 { 2 } else { 1 };
    let tcp_tasks: Vec<_> = tcp_listeners
        .into_iter()
        .map(|listener| {
            assert_eq!(listener.local_addr().unwrap().port(), port);
            tokio::spawn(async move {
                for _ in 0..conns_per_listener {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut val = [0_u8; 1];
                    stream.read_exact(&mut val).await.unwrap();
                    stream.write_all(&val).await.unwrap();
                }
            })
        })
        .collect();
    for (address, value) in [
        (SocketAddr::from(([127, 0, 0, 1], port)), 4),
        (SocketAddr::from((Ipv6Addr::LOCALHOST, port)), 6),
    ] {
        let mut client = timeout(Duration::from_secs(2), TcpStream::connect(address)).await.unwrap().unwrap();
        client.write_all(&[value]).await.unwrap();
        let mut reply = [0_u8; 1];
        timeout(Duration::from_secs(2), client.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply, [value]);
    }
    for task in tcp_tasks {
        timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
    }
}

async fn run_duplex_request(
    pipeline: CorePipeline,
    peer: SocketAddr,
    local: SocketAddr,
    raw_req: &[u8],
    reject_timeout: Duration,
    buf_cap: usize,
) -> (
    watch::Sender<bool>,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let (mut client, server) = duplex(buf_cap);
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_io_with_options(
        server, peer, local, rx, pipeline, None, reject_timeout,
    ));
    client.write_all(raw_req).await.unwrap();
    (tx, client, task)
}

#[tokio::test]
async fn loopback_queries_process_and_lan_client_skips_process_lookup() {
    let dir = temp_data_dir("process_scope");
    let backend = Arc::new(CountingProcessBackend::new());
    backend.responses.lock().unwrap().insert(
        SocketQuery::tcp("127.0.0.1:51001".parse().unwrap(), "127.0.0.1:7890".parse().unwrap()),
        ProcessIdentity { pid: 77, name: "special-app.exe".to_owned(), path: Some(r"C:\Apps\special-app.exe".to_owned()) },
    );
    let pipeline = build_test_pipeline(&dir, "rules:\n  - PROCESS-NAME,special-app.exe,REJECT\n  - MATCH,REJECT-DROP\n", RoutingMode::Rule, Arc::new(FailingDomainResolver), Some(Arc::clone(&backend)));

    let (_s1, mut c_lo, t_lo) = run_duplex_request(pipeline.clone(), "[::ffff:127.0.0.1]:51001".parse().unwrap(), "[::ffff:127.0.0.1]:7890".parse().unwrap(), b"GET http://any.test/ HTTP/1.1\r\nHost: any.test\r\n\r\n", Duration::from_secs(2), 4096).await;
    let mut resp = String::new();
    c_lo.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    t_lo.await.unwrap().unwrap();

    let (_s2, mut c_lan, t_lan) = run_duplex_request(pipeline.clone(), "192.168.1.50:51002".parse().unwrap(), "192.168.1.1:7890".parse().unwrap(), b"GET http://any.test/ HTTP/1.1\r\nHost: any.test\r\n\r\n", Duration::from_secs(2), 4096).await;
    let mut buf = Vec::new();
    c_lan.read_to_end(&mut buf).await.unwrap();
    assert!(buf.is_empty());
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    t_lan.await.unwrap().unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn loopback_lookup_failure_keeps_not_process_rule_unavailable() {
    let dir = temp_data_dir("process_unknown");
    let pipeline = build_test_pipeline(&dir, "rules:\n  - NOT,((PROCESS-NAME,special-app.exe)),REJECT\n  - MATCH,REJECT-DROP\n", RoutingMode::Rule, Arc::new(FailingDomainResolver), None);
    let (_s, mut client, task) = run_duplex_request(pipeline.clone(), "127.0.0.1:59999".parse().unwrap(), "127.0.0.1:7890".parse().unwrap(), b"GET http://any.test/ HTTP/1.1\r\nHost: any.test\r\n\r\n", Duration::from_secs(2), 4096).await;
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    assert!(buf.is_empty());
    task.await.unwrap().unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reject_and_reject_drop_cover_forward_and_connect_with_write_timeout() {
    let dir = temp_data_dir("reject_actions");
    let pipeline = build_test_pipeline(&dir, "rules:\n  - DOMAIN,reject.test,REJECT\n  - DOMAIN,drop.test,REJECT-DROP\n  - MATCH,DIRECT\n", RoutingMode::Rule, Arc::new(FailingDomainResolver), None);

    let (_s1, mut c1, t1) = run_duplex_request(pipeline.clone(), "192.168.1.2:10001".parse().unwrap(), "192.168.1.1:7890".parse().unwrap(), b"CONNECT reject.test:443 HTTP/1.1\r\nHost: reject.test:443\r\n\r\n", Duration::from_secs(2), 4096).await;
    let mut resp = String::new();
    c1.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
    t1.await.unwrap().unwrap();

    let (_s2, mut c2, t2) = run_duplex_request(pipeline.clone(), "192.168.1.2:10002".parse().unwrap(), "192.168.1.1:7890".parse().unwrap(), b"CONNECT drop.test:443 HTTP/1.1\r\nHost: drop.test:443\r\n\r\n", Duration::from_secs(2), 4096).await;
    let mut dropped = Vec::new();
    c2.read_to_end(&mut dropped).await.unwrap();
    assert!(dropped.is_empty());
    t2.await.unwrap().unwrap();

    let (_s3, stalled_c, t3) = run_duplex_request(pipeline.clone(), "192.168.1.2:10003".parse().unwrap(), "192.168.1.1:7890".parse().unwrap(), b"GET http://reject.test/ HTTP/1.1\r\nHost: reject.test\r\n\r\n", Duration::from_millis(80), 16).await;
    timeout(Duration::from_secs(1), t3).await.expect("403 写超时必须强断连接").unwrap().unwrap();
    drop(stalled_c);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn start_preserves_addr_in_use_error_kind() {
    let dir = temp_data_dir("addr_in_use");
    let pipeline = build_test_pipeline(&dir, "rules:\n  - MATCH,DIRECT\n", RoutingMode::Direct, Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST))), None);
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let settings = ProxyListenerConfig { allow_lan: false, port: occupied.local_addr().unwrap().port(), ..ProxyListenerConfig::default() };
    let Err(error) = HttpProxyServer::start(settings, pipeline.clone()).await else {
        panic!("端口已被占用时应返回错误");
    };
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    drop(occupied);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ipv6_fallback_predicate_rejects_permission_and_addr_in_use() {
    assert!(!is_ipv6_unavailable(&io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(!is_ipv6_unavailable(&io::Error::from(io::ErrorKind::AddrInUse)));
    assert!(is_ipv6_unavailable(&io::Error::from(io::ErrorKind::Unsupported)));
    assert!(is_ipv6_unavailable(&io::Error::from(io::ErrorKind::AddrNotAvailable)));
}
