use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use vague_core::{
    ProxyListenerConfig, SsProxyConfig,
    inbound::http_proxy::HttpProxyServer,
    outbound::OutboundTarget,
    pipeline::CorePipeline,
    probe::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger},
    routing::{MatchSource, ReloadTarget, RouteAction, RouteDecision, RoutingMode, RoutingPaths, TrackPolicy},
    tracker::{ConnectionMeta, InboundType, NetworkType},
};

use crate::common;
use super::support::{
    GROUP_A_PSK, MockSsServer, SERVER_PSK, build_pipeline, read_connect_status, temp_dir,
};

async fn open_hold_tunnel(proxy_addr: SocketAddr, host: &str) -> TcpStream {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:9000 HTTP/1.1\r\nHost: {host}:9000\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    assert!(read_connect_status(&mut stream).await.unwrap().starts_with("HTTP/1.1 200"));
    stream.write_all(b"hold-req").await.unwrap();
    let mut ack = [0_u8; 8];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack)).await.unwrap().unwrap();
    assert_eq!(&ack, b"hold-ack");
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_routing_disconnects_changed_http_tunnel_while_keeping_unchanged_tunnel_alive() {
    let mock_ss = MockSsServer::start().await;
    let dir = temp_dir("reload_disconnect");
    let rule_yaml = "rules:\n  - DOMAIN,hold-change.example.test,GroupA\n  - DOMAIN,hold-keep.example.test,GroupA\n  - MATCH,DIRECT\n";
    let pipeline = build_pipeline(&dir, rule_yaml, RoutingMode::Rule, mock_ss.endpoint, HashMap::new());
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", common::bindable_tcp_udp_port().await), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    let mut changed = open_hold_tunnel(proxy_addr, "hold-change.example.test").await;
    let _kept = open_hold_tunnel(proxy_addr, "hold-keep.example.test").await;

    let next_yaml = "rules:\n  - DOMAIN,hold-change.example.test,NodeB\n  - DOMAIN,hold-keep.example.test,GroupA\n  - MATCH,DIRECT\n";
    std::fs::write(&RoutingPaths::from_data_dir(&dir).rule_yaml, next_yaml).unwrap();
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(tokio::time::timeout(Duration::from_secs(3), changed.read_to_end(&mut Vec::new())).await.unwrap().is_ok());
    tokio::time::sleep(Duration::from_millis(80)).await;
    let remaining = pipeline.tracker().snapshot().connections;
    assert_eq!(remaining.len(), 1);
    assert_eq!((remaining[0].host.as_str(), remaining[0].outbound.as_str()), ("hold-keep.example.test", "GroupA"));

    let _ = pipeline.tracker().close_all_connections();
    server.stop_and_wait().await;
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_routing_with_new_process_path_rule_disconnects_existing_tunnel() {
    let mock_ss = MockSsServer::start().await;
    let dir = temp_dir("reload_proc_path");
    let pipeline = build_pipeline(&dir, "rules:\n  - DOMAIN,hold-proc-reload.example.test,GroupA\n  - MATCH,DIRECT\n", RoutingMode::Rule, mock_ss.endpoint, HashMap::new());
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", common::bindable_tcp_udp_port().await), pipeline.clone()).await.unwrap();
    let mut tunnel = open_hold_tunnel(server.local_addrs()[0], "hold-proc-reload.example.test").await;

    let exe_path_str = std::env::current_exe().unwrap().to_string_lossy().replace('\\', "/");
    assert!(pipeline.tracker().snapshot().connections.iter().find(|c| c.host == "hold-proc-reload.example.test").unwrap().process_path.is_some());
    let next_yaml = format!("rules:\n  - 'PROCESS-PATH,{exe_path_str},NodeB'\n  - DOMAIN,hold-proc-reload.example.test,GroupA\n  - MATCH,DIRECT\n");
    std::fs::write(&RoutingPaths::from_data_dir(&dir).rule_yaml, next_yaml).unwrap();
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(tokio::time::timeout(Duration::from_secs(3), tunnel.read_to_end(&mut Vec::new())).await.unwrap().is_ok());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!pipeline.tracker().snapshot().connections.iter().any(|c| c.host == "hold-proc-reload.example.test"));

    server.stop_and_wait().await;
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
}

#[tokio::test]
async fn http_proxy_direct_tcp_failure_emits_probe_event_and_non_rule_stays_silent() {
    let dir = temp_dir("probe_e2e_http");
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 5\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let mut rx = pipeline.probe().subscribe();
    let closed_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", listen_port), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    let connect_req = format!("CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n");
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(connect_req.as_bytes()).await.unwrap();
    assert!(read_connect_status(&mut client).await.unwrap().starts_with("HTTP/1.1 502"));
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!((event.inbound, event.protocol, event.destination_port), (vague_core::routing::InboundKind::Http, ProbeProtocol::Tcp, closed_port));

    pipeline.set_mode(RoutingMode::Direct);
    let mut client2 = TcpStream::connect(proxy_addr).await.unwrap();
    client2.write_all(connect_req.as_bytes()).await.unwrap();
    let _ = read_connect_status(&mut client2).await.unwrap();
    assert!(rx.try_recv().is_err());
    server.stop_and_wait().await;
    pipeline.shutdown().await;
}

async fn persist_five_probe_failures(pipeline: &CorePipeline, paths: &RoutingPaths) {
    let dead_ss_cfg = SsProxyConfig::with_user_psks("127.0.0.1:1".parse().unwrap(), SERVER_PSK, [("GroupA".to_owned(), GROUP_A_PSK.to_owned())]);
    pipeline.update_ss_proxy(dead_ss_cfg).unwrap();
    let fail_target = ProbeTarget::Domain("e2e-five-fail.test".to_owned());
    let (_tx, mut cancel_rx) = watch::channel(false);
    let fail_decision = RouteDecision {
        source: MatchSource::TempProbe, action: RouteAction::Proxy("GroupA".to_owned()),
        rule_type: "TEMP-PROBE".to_owned(), rule_payload: "e2e-five-fail.test".to_owned(),
        outbound: "GroupA".to_owned(), resolved_ips: Vec::new(), track_policy: TrackPolicy::Tracked,
    };
    let fail_meta = ConnectionMeta {
        inbound_type: InboundType::Http, network: NetworkType::Tcp, host: "e2e-five-fail.test".to_owned(),
        destination_ip: None, destination_port: 443, source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), source_port: 55001,
        process_name: None, process_path: None, rule_type: "TEMP-PROBE".to_owned(),
        rule_payload: "e2e-five-fail.test".to_owned(), outbound: "GroupA".to_owned(),
    };
    for _ in 0..5 {
        pipeline.probe().emit_event(ProbeEvent {
            target: fail_target.clone(), protocol: ProbeProtocol::Tcp, trigger: ProbeTrigger::TcpConnectFailed,
            inbound: vague_core::routing::InboundKind::Http, flow_id: None, destination_port: 443, source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), source_port: 55001,
        });
        let _ = pipeline.connect_managed_tcp(&fail_decision, OutboundTarget::domain("e2e-five-fail.test", 443).unwrap(), None, fail_meta.clone(), tokio::time::Instant::now() + Duration::from_secs(2), &mut cancel_rx).await;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(pipeline.probe().is_skipped(&fail_target));
    assert!(std::fs::read_to_string(&paths.skip_probe_auto_yaml).unwrap().contains("e2e-five-fail.test"));
}

#[tokio::test]
async fn temp_probe_e2e_closes_direct_verifies_via_proxy_and_persists_five_failures() {
    let dir = temp_dir("temp_probe_e2e");
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: GroupA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    let mock_ss = MockSsServer::start().await;
    let mut hosts = HashMap::new();
    hosts.insert("e2e-pass.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(&dir, "rules:\n  - MATCH,DIRECT\n", RoutingMode::Rule, mock_ss.endpoint, hosts);
    pipeline.set_probe_group(Some("GroupA".to_owned()));
    let mut verified_rx = pipeline.subscribe_verified_probes();
    let listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", listen_port), pipeline.clone()).await.unwrap();
    let proxy_addr = server.local_addrs()[0];

    let direct_guard = pipeline.tracker().register(ConnectionMeta { inbound_type: InboundType::Http, network: NetworkType::Tcp, host: "e2e-pass.test".to_owned(), destination_ip: None, destination_port: 80, source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), source_port: 55000, process_name: None, process_path: None, rule_type: "MATCH".to_owned(), rule_payload: String::new(), outbound: "DIRECT".to_owned() }, None);
    let mut direct_cancel = direct_guard.cancel_signal();
    let closed_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let mut client1 = TcpStream::connect(proxy_addr).await.unwrap();
    client1.write_all(format!("CONNECT e2e-pass.test:{closed_port} HTTP/1.1\r\nHost: e2e-pass.test:{closed_port}\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_connect_status(&mut client1).await.unwrap().starts_with("HTTP/1.1 200"));
    assert!(*direct_cancel.borrow_and_update());
    client1.write_all(b"ping\n").await.unwrap();
    let mut first_reply = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client1.read(&mut first_reply)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first_reply[..n]).contains(&format!("ss-tcp:GroupA:e2e-pass.test:{closed_port}")));
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), verified_rx.recv()).await.unwrap().unwrap().target, ProbeTarget::Domain("e2e-pass.test".to_owned()));
    drop(client1);

    let mut client2 = TcpStream::connect(proxy_addr).await.unwrap();
    client2.write_all(b"GET http://e2e-pass.test/ok HTTP/1.1\r\nHost: e2e-pass.test\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp = Vec::new();
    client2.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("ss-tcp:GroupA:e2e-pass.test:80"));

    server.stop_and_wait().await;
    drop(direct_guard);
    mock_ss.shutdown().await;
    persist_five_probe_failures(&pipeline, &paths).await;
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

async fn assert_persisted_probe_rule_and_quic(pipeline: &CorePipeline, paths: &RoutingPaths) {
    let tcp_req = vague_core::routing::RouteRequest { inbound: vague_core::routing::InboundKind::Http, protocol: vague_core::routing::FlowProtocol::Tcp, domain: Some("persist.test".to_owned()), dst_ip: None, dst_port: 443, ip_family_hint: None, process_name: None, process_path: None, udp_payload: None };
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let d = pipeline.routing().route(&tcp_req).await;
            if paths.probe_yaml.is_file() && d.source == MatchSource::Rule && d.rule_type == "RULE-SET" { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    assert!(std::fs::read_to_string(&paths.probe_yaml).unwrap().contains("DOMAIN,persist.test"));
    let snap = pipeline.routing().rules_snapshot();
    assert_eq!((snap[0].rule_type.as_str(), snap[0].payload.as_str(), snap[0].outbound.as_str()), ("RULE-SET", "probe_proxy", "GroupA"));

    let quic_req = vague_core::routing::RouteRequest { inbound: vague_core::routing::InboundKind::Tun, protocol: vague_core::routing::FlowProtocol::Udp, domain: Some("persist.test".to_owned()), dst_ip: None, dst_port: 443, ip_family_hint: None, process_name: None, process_path: None, udp_payload: Some(&[0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xaa]) };
    assert_eq!(pipeline.routing().route(&quic_req).await.action, RouteAction::Reject);
    pipeline.set_block_quic_proxy(false);
    let allowed = pipeline.routing().route(&quic_req).await;
    assert_eq!((allowed.source, allowed.rule_type.as_str(), allowed.action), (MatchSource::Rule, "RULE-SET", RouteAction::Proxy("GroupA".to_owned())));
}

#[tokio::test]
async fn verified_probe_persists_probe_and_rule_yaml_and_follows_quic_block_switch() {
    let dir = temp_dir("probe_persist_e2e");
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: GroupA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    let mock_ss = MockSsServer::start().await;
    let mut hosts = HashMap::new();
    hosts.insert("persist.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(&dir, "rules:\n  - MATCH,DIRECT\n", RoutingMode::Rule, mock_ss.endpoint, hosts);
    pipeline.set_probe_group(Some("GroupA".to_owned()));
    let mut probe_rx = pipeline.probe().subscribe();
    let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut server = HttpProxyServer::start(ProxyListenerConfig::new(false, "127.0.0.1", port), pipeline.clone()).await.unwrap();

    let closed_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let mut c1 = TcpStream::connect(server.local_addrs()[0]).await.unwrap();
    c1.write_all(format!("CONNECT persist.test:{closed_port} HTTP/1.1\r\nHost: persist.test:{closed_port}\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_connect_status(&mut c1).await.unwrap().starts_with("HTTP/1.1 200"));
    let _ = tokio::time::timeout(Duration::from_secs(2), probe_rx.recv()).await.unwrap().unwrap();
    c1.write_all(b"ping\n").await.unwrap();
    let mut first_reply = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut first_reply)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first_reply[..n]).contains(&format!("ss-tcp:GroupA:persist.test:{closed_port}")));
    drop(c1);

    let mut c2 = TcpStream::connect(server.local_addrs()[0]).await.unwrap();
    c2.write_all(b"GET http://persist.test/ok HTTP/1.1\r\nHost: persist.test\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp = Vec::new();
    c2.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("ss-tcp:GroupA:persist.test:80"));

    assert_persisted_probe_rule_and_quic(&pipeline, &paths).await;
    let mut c3 = TcpStream::connect(server.local_addrs()[0]).await.unwrap();
    c3.write_all(b"GET http://persist.test/again HTTP/1.1\r\nHost: persist.test\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp3 = Vec::new();
    c3.read_to_end(&mut resp3).await.unwrap();
    assert!(String::from_utf8_lossy(&resp3).contains("ss-tcp:GroupA:persist.test:80"));
    assert!(probe_rx.try_recv().is_err());

    server.stop_and_wait().await;
    pipeline.shutdown().await;
    mock_ss.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
