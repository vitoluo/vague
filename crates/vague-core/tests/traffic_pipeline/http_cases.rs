use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};
use vague_core::{
    ProxyListenerConfig,
    inbound::http_proxy::HttpProxyServer,
    outbound::OutboundTarget,
    pipeline::CorePipeline,
    routing::{ReloadTarget, RoutingMode, RoutingPaths},
    tracker::{InboundType, NetworkType},
};

use crate::common;
use super::support::{
    MockSsServer, build_pipeline, read_connect_status, read_http_response, start_direct_tcp_server,
    temp_dir,
};

async fn verify_http_direct_and_reject(
    proxy_addr: SocketAddr,
    direct_addr: SocketAddr,
    direct_hits: &AtomicUsize,
    mock_ss: &MockSsServer,
) {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("GET http://direct.local.test:{}/hello HTTP/1.1\r\nHost: direct.local.test:{}\r\nConnection: close\r\n\r\n", direct_addr.port(), direct_addr.port());
    client.write_all(req.as_bytes()).await.unwrap();
    let resp = read_http_response(&mut client).await.unwrap();
    assert!(resp.contains("200 OK") && resp.ends_with("direct-http"));

    let mut connect = TcpStream::connect(proxy_addr).await.unwrap();
    let creq = format!("CONNECT direct.local.test:{} HTTP/1.1\r\nHost: direct.local.test:{}\r\n\r\n", direct_addr.port(), direct_addr.port());
    connect.write_all(creq.as_bytes()).await.unwrap();
    assert!(read_connect_status(&mut connect).await.unwrap().starts_with("HTTP/1.1 200"));
    connect.write_all(b"ping-direct").await.unwrap();
    connect.shutdown().await.unwrap();
    assert_eq!(read_http_response(&mut connect).await.unwrap(), "direct-tcp:ping-direct");

    let mut reject_client = TcpStream::connect(proxy_addr).await.unwrap();
    reject_client.write_all(b"GET http://reject.example.test:80/ HTTP/1.1\r\nHost: reject.example.test\r\nConnection: close\r\n\r\n").await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), read_http_response(&mut reject_client)).await.unwrap().unwrap().starts_with("HTTP/1.1 403"));

    let mut drop_client = TcpStream::connect(proxy_addr).await.unwrap();
    drop_client.write_all(b"CONNECT drop.example.test:443 HTTP/1.1\r\nHost: drop.example.test:443\r\n\r\n").await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), read_http_response(&mut drop_client)).await.unwrap().unwrap().is_empty());
    assert_eq!((direct_hits.load(Ordering::Relaxed), mock_ss.ss_count()), (2, 0));
}

async fn verify_http_proxy_groups_and_18_fields(proxy_addr: SocketAddr, pipeline: &CorePipeline) {
    let mut group_a = TcpStream::connect(proxy_addr).await.unwrap();
    group_a.write_all(b"GET http://group-a.example.test:8080/api HTTP/1.1\r\nHost: group-a.example.test:8080\r\nConnection: close\r\n\r\n").await.unwrap();
    assert!(read_http_response(&mut group_a).await.unwrap().contains("ss-tcp:GroupA:group-a.example.test:8080:"));

    let mut node_b = TcpStream::connect(proxy_addr).await.unwrap();
    node_b.write_all(b"CONNECT node-b.example.test:8443 HTTP/1.1\r\nHost: node-b.example.test:8443\r\n\r\n").await.unwrap();
    assert!(read_connect_status(&mut node_b).await.unwrap().starts_with("HTTP/1.1 200"));
    node_b.write_all(b"hello-b").await.unwrap();
    node_b.shutdown().await.unwrap();
    assert_eq!(read_http_response(&mut node_b).await.unwrap(), "ss-tcp:NodeB:node-b.example.test:8443:hello-b");

    let mut hold = TcpStream::connect(proxy_addr).await.unwrap();
    hold.write_all(b"CONNECT hold-a.example.test:9000 HTTP/1.1\r\nHost: hold-a.example.test:9000\r\n\r\n").await.unwrap();
    assert!(read_connect_status(&mut hold).await.unwrap().starts_with("HTTP/1.1 200"));
    hold.write_all(b"hold-req").await.unwrap();
    let mut probe = [0_u8; 8];
    tokio::time::timeout(Duration::from_secs(2), hold.read_exact(&mut probe)).await.unwrap().unwrap();
    assert_eq!(&probe, b"hold-ack");

    let snap = pipeline.tracker().snapshot();
    let conn = snap.connections.iter().find(|c| c.host == "hold-a.example.test").unwrap();
    assert!(conn.id > 0 && conn.source_ip.is_loopback() && conn.source_port > 0);
    assert!(conn.process_name.is_some() && conn.process_path.is_some());
    assert!(conn.upload_bytes > 0 && conn.download_bytes > 0 && conn.start_time.ends_with("+08:00"));
    assert_eq!((conn.inbound_type, conn.network, conn.destination_port, conn.rule_type.as_str(), conn.rule_payload.as_str(), conn.outbound.as_str()), (InboundType::Http, NetworkType::Tcp, 9000, "DOMAIN", "hold-a.example.test", "GroupA"));
    let _ = (conn.upload_rate, conn.download_rate, conn.destination_ip);

    let hold_id = conn.id;
    assert!(pipeline.tracker().close_connection(hold_id));
    assert!(tokio::time::timeout(Duration::from_secs(3), hold.read_to_end(&mut Vec::new())).await.unwrap().is_ok());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!pipeline.tracker().snapshot().connections.iter().any(|c| c.id == hold_id));
}

async fn verify_http_process_rules_reload(proxy_addr: SocketAddr, dir: &Path, pipeline: &CorePipeline) {
    let exe_path = std::env::current_exe().unwrap();
    let exe_name = exe_path.file_name().unwrap().to_string_lossy().into_owned();
    let exe_path_str = exe_path.to_string_lossy().replace('\\', "/");
    let proc_yaml = format!("rules:\n  - 'PROCESS-PATH,{exe_path_str},NodeB'\n  - 'PROCESS-NAME,{exe_name},GroupA'\n  - MATCH,REJECT\n");
    std::fs::write(&RoutingPaths::from_data_dir(dir).rule_yaml, proc_yaml).unwrap();
    pipeline.routing().reload(ReloadTarget::All).unwrap();

    let mut proc_conn = TcpStream::connect(proxy_addr).await.unwrap();
    proc_conn.write_all(b"CONNECT hold-proc.example.test:443 HTTP/1.1\r\nHost: hold-proc.example.test:443\r\n\r\n").await.unwrap();
    assert!(read_connect_status(&mut proc_conn).await.unwrap().starts_with("HTTP/1.1 200"));
    proc_conn.write_all(b"proc-req").await.unwrap();
    let mut head = [0_u8; 8];
    tokio::time::timeout(Duration::from_secs(2), proc_conn.read_exact(&mut head)).await.unwrap().unwrap();
    assert_eq!(&head, b"hold-ack");

    let snap = pipeline.tracker().snapshot();
    let entry = snap.connections.iter().find(|c| c.host == "hold-proc.example.test").unwrap();
    assert_eq!(entry.outbound, "NodeB");
    assert_eq!(entry.process_name.as_deref(), Some(exe_name.as_str()));
    assert!(entry.process_path.is_some());
    assert_eq!(pipeline.tracker().close_all_connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_proxy_routes_multi_strategy_process_rules_and_reports_18_tracker_fields() {
    let mock_ss = MockSsServer::start().await;
    let (direct_addr, direct_hits, direct_shutdown) = start_direct_tcp_server().await;
    let dir = temp_dir("http");
    let rule_yaml = "rules:\n  - DOMAIN,direct.local.test,DIRECT\n  - DOMAIN,group-a.example.test,GroupA\n  - DOMAIN,node-b.example.test,NodeB\n  - DOMAIN,hold-a.example.test,GroupA\n  - DOMAIN,reject.example.test,REJECT\n  - DOMAIN,drop.example.test,REJECT-DROP\n  - MATCH,REJECT\n";
    let mut hosts = HashMap::new();
    hosts.insert("direct.local.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(&dir, rule_yaml, RoutingMode::Rule, mock_ss.endpoint, hosts);
    let proxy_port = common::bindable_tcp_udp_port().await;
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", proxy_port), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    verify_http_direct_and_reject(proxy_addr, direct_addr, &direct_hits, &mock_ss).await;
    verify_http_proxy_groups_and_18_fields(proxy_addr, &pipeline).await;
    verify_http_process_rules_reload(proxy_addr, &dir, &pipeline).await;

    server.stop_and_wait().await;
    pipeline.shutdown().await;
    let _ = direct_shutdown.send(true);
    mock_ss.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_inbound_and_tracker_per_second_summary_capture_short_lived_traffic() {
    let mock_ss = MockSsServer::start().await;
    let dir = temp_dir("internal");
    let pipeline = build_pipeline(&dir, "rules:\n  - DOMAIN,group-a.example.test,GroupA\n  - MATCH,GroupA\n", RoutingMode::Rule, mock_ss.endpoint, HashMap::new());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let mut stream = pipeline.connect_internal_tcp(OutboundTarget::domain("group-a.example.test", 443).unwrap(), tokio::time::Instant::now() + Duration::from_secs(5), &mut cancel_rx).await.unwrap();
    let conn_id = stream.connection_id().unwrap();
    let during = pipeline.tracker().snapshot();
    let conn = during.connections.iter().find(|c| c.id == conn_id).unwrap();
    assert_eq!((conn.inbound_type, conn.outbound.as_str()), (InboundType::Internal, "GroupA"));

    stream.write_all(b"internal-payload").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"ss-tcp:GroupA:group-a.example.test:443:internal-payload");
    stream.close_now().await.unwrap();

    let sampled = pipeline.tracker().sample_once();
    assert!(sampled.connections.is_empty());
    assert_eq!((sampled.summary.total_upload, sampled.summary.upload_rate), (16, 16));
    assert!(sampled.summary.total_download >= reply.len() as u64 && sampled.summary.download_rate >= reply.len() as u64);
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
}
