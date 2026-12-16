use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{Address, tcprelay::ProxyServerStream},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::super::test_support::{
    ScriptedSsMode, StubDomainResolver, TEST_SERVER_PSK, TEST_USER_PSK, build_test_pipeline,
    read_http_response, start_scripted_ss_tcp_server, temp_data_dir,
};
use super::super::{HttpProxyServer, ProxyListenerConfig};
use crate::SsProxyConfig;
use crate::pipeline::CorePipeline;
use crate::probe::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger};
use crate::routing::RoutingMode;
use crate::tracker::InboundType;

async fn spawn_counting_origin() -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts_clone = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap() == 0 { return; }
                    while !line.trim().is_empty() {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap() == 0 { return; }
                    }
                    reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                }
            });
        }
    });
    (port, accepts, task)
}

async fn spawn_ss_tunnel_server(server_psk: &str, group_psk: &str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_cfg = ServerConfig::new(endpoint, server_psk.to_owned(), CipherKind::AEAD2022_BLAKE3_AES_128_GCM).unwrap();
    let user_a = ServerUser::with_encoded_key("GroupA", group_psk).unwrap();
    let expected_key = user_a.key().to_vec();
    let mut um = ServerUserManager::new();
    um.add_user(user_a);
    let um = Arc::new(um);
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = ProxyServerStream::from_stream_with_user_manager(SsContext::new_shared(ServerType::Server), tcp, server_cfg.method(), server_cfg.key(), Some(um));
        assert_eq!(stream.handshake().await.unwrap(), Address::DomainNameAddress("tunnel.secret.invalid".to_owned(), 443));
        assert_eq!(stream.user_key(), Some(expected_key.as_slice()));
        let mut buf = [0_u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
        let mut tail = [0_u8; 8];
        let _ = stream.read(&mut tail).await;
    });
    (endpoint, task)
}

async fn verify_forward_pool_eviction(proxy_addr: SocketAddr, origin_port: u16, origin_accepts: &AtomicUsize, pipeline: &CorePipeline) {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    for (idx, expected) in [(1, 1), (2, 1)] {
        let req = format!("GET http://direct.origin.invalid:{origin_port}/{idx} HTTP/1.1\r\nHost: direct.origin.invalid:{origin_port}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("ok"));
        assert_eq!(origin_accepts.load(Ordering::SeqCst), expected);
    }
    pipeline.active_routes().bump_generation();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let req3 = format!("GET http://direct.origin.invalid:{origin_port}/3 HTTP/1.1\r\nHost: direct.origin.invalid:{origin_port}\r\n\r\n");
    client.write_all(req3.as_bytes()).await.unwrap();
    let resp3 = read_http_response(&mut client).await;
    assert!(resp3.starts_with("HTTP/1.1 200 OK") && resp3.ends_with("ok"));
    assert_eq!(origin_accepts.load(Ordering::SeqCst), 2);
}

async fn verify_connect_tunnel_close_by_id(proxy_addr: SocketAddr, pipeline: &CorePipeline) {
    let mut tunnel_client = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel_client.write_all(b"CONNECT tunnel.secret.invalid:443 HTTP/1.1\r\nHost: tunnel.secret.invalid:443\r\n\r\n").await.unwrap();
    let mut head = [0_u8; 128];
    let n = timeout(Duration::from_secs(2), tunnel_client.read(&mut head)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
    tunnel_client.write_all(b"ping").await.unwrap();
    let mut pong = [0_u8; 4];
    timeout(Duration::from_secs(2), tunnel_client.read_exact(&mut pong)).await.unwrap().unwrap();
    assert_eq!(&pong, b"pong");

    let snap = pipeline.tracker().snapshot();
    let conn = snap.connections.iter().find(|c| c.host == "tunnel.secret.invalid").unwrap();
    assert_eq!((conn.inbound_type, conn.outbound.as_str(), conn.upload_bytes, conn.download_bytes), (InboundType::Http, "GroupA", 4, 4));
    assert!(pipeline.tracker().close_connection(conn.id));
    let mut eof = [0_u8; 4];
    assert!(matches!(timeout(Duration::from_secs(2), tunnel_client.read(&mut eof)).await.unwrap(), Ok(0) | Err(_)));
}

#[tokio::test]
async fn forward_and_connect_preserve_domain_route_by_strategy_evict_pool_and_close_by_id() {
    let dir = temp_data_dir("forward_connect");
    let (origin_port, origin_accepts, origin_task) = spawn_counting_origin().await;
    let (ss_endpoint, ss_task) = spawn_ss_tunnel_server(TEST_SERVER_PSK, TEST_USER_PSK).await;
    let pipeline = build_test_pipeline(&dir, "rules:\n  - DOMAIN,direct.origin.invalid,DIRECT\n  - DOMAIN,tunnel.secret.invalid,GroupA\n  - MATCH,DIRECT\n", RoutingMode::Rule, Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST))), None);
    pipeline.update_ss_proxy(SsProxyConfig::with_user_psks(ss_endpoint, TEST_SERVER_PSK, [("GroupA".to_owned(), TEST_USER_PSK.to_owned())])).unwrap();
    assert!(HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", 0), pipeline.clone()).await.is_err());

    let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", port), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    verify_forward_pool_eviction(proxy_addr, origin_port, &origin_accepts, &pipeline).await;
    timeout(Duration::from_secs(2), origin_task).await.unwrap().unwrap();
    verify_connect_tunnel_close_by_id(proxy_addr, &pipeline).await;
    timeout(Duration::from_secs(2), ss_task).await.unwrap().unwrap();
    drop(server);
    timeout(Duration::from_secs(2), pipeline.shutdown()).await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_proxy_forward_isolates_handshake_and_upgrade_and_ignores_tls_error() {
    let dir = temp_data_dir("http_probe_forward");
    let pipeline = build_test_pipeline(&dir, "rules:\n  - MATCH,DIRECT\n", RoutingMode::Rule, Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST))), None);
    fs::write(&pipeline.routing().paths().probe_config_yaml, "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 3\nlow_speed:\n  enabled: true\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    pipeline.reload_probe_config().await.unwrap();
    let mut rx = pipeline.probe().subscribe();

    let bad_tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_port = bad_tls.local_addr().unwrap().port();
    let tls_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_tls.accept().await { let _ = s.write_all(b"NOT-TLS").await; }
    });
    let listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", listen_port), pipeline.clone()).await.unwrap();

    let mut client = TcpStream::connect(server.local_addrs()[0]).await.unwrap();
    let req = format!("GET https://127.0.0.1:{bad_port}/test HTTP/1.1\r\nHost: 127.0.0.1:{bad_port}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = [0_u8; 64];
    let n = client.read(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp[..n]).contains("502"));
    assert!(rx.try_recv().is_err());

    drop(client);
    tls_task.abort();
    server.stop_and_wait().await;
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn emit_http_probe(pipeline: &CorePipeline, host: &str) {
    pipeline.probe().emit_event(ProbeEvent {
        target: ProbeTarget::Domain(host.to_owned()),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectFailed,
        inbound: InboundType::Http,
        connection_id: None,
        flow_id: None,
        destination_port: 80,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 40000,
    });
}

#[tokio::test]
async fn http_proxy_temp_probe_verifies_first_byte_rolls_back_zero_byte_and_disarms_on_stop() {
    let dir = temp_data_dir("http_temp_probe");
    let pipeline = build_test_pipeline(&dir, "rules:\n  - MATCH,DIRECT\n", RoutingMode::Rule, Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST))), None);
    fs::write(&pipeline.routing().paths().probe_config_yaml, "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    pipeline.reload_probe_config().await.unwrap();
    let (ss_endpoint, _ss_task, ss_behavior) = start_scripted_ss_tcp_server().await;
    pipeline.update_ss_proxy(SsProxyConfig::with_user_psks(ss_endpoint, TEST_SERVER_PSK, [("__vague_probe__".to_owned(), TEST_USER_PSK.to_owned())])).unwrap();
    pipeline.set_probe_group(Some("__vague_probe__".to_owned()));
    let listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", listen_port), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    *ss_behavior.lock().unwrap() = ScriptedSsMode::ZeroByteClose;
    emit_http_probe(&pipeline, "eof-fwd.test");
    let mut buf = [0_u8; 128];
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(b"GET http://eof-fwd.test/ HTTP/1.1\r\nHost: eof-fwd.test\r\n\r\n").await.unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("502"));
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("eof-fwd.test".to_owned())));

    *ss_behavior.lock().unwrap() = ScriptedSsMode::EchoOk;
    let mut verified_rx = pipeline.subscribe_verified_probes();
    emit_http_probe(&pipeline, "ok-connect.test");
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(b"CONNECT ok-connect.test:80 HTTP/1.1\r\nHost: ok-connect.test:80\r\n\r\n").await.unwrap();
    let n = c2.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200"));
    c2.write_all(b"HELLO\n").await.unwrap();
    assert!(c2.read(&mut buf).await.unwrap() > 0);
    assert_eq!(verified_rx.try_recv().unwrap().target, ProbeTarget::Domain("ok-connect.test".to_owned()));

    *ss_behavior.lock().unwrap() = ScriptedSsMode::HoldSilent;
    emit_http_probe(&pipeline, "stop-disarm.test");
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    c3.write_all(b"CONNECT stop-disarm.test:80 HTTP/1.1\r\nHost: stop-disarm.test:80\r\n\r\n").await.unwrap();
    let _ = c3.read(&mut buf).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.stop_and_wait().await;
    assert!(!pipeline.probe().is_skipped(&ProbeTarget::Domain("stop-disarm.test".to_owned())));

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
