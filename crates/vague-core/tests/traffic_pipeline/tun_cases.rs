use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
    time::Duration,
};

use tokio::sync::{mpsc, watch};
use vague_core::{
    SsProxyConfig, TunSessionContext, TunSessionId,
    dns::RecordType,
    inbound::tun::run_tun_inbound,
    pipeline::CorePipeline,
    routing::RoutingMode,
    tracker::{InboundType, NetworkType},
    tun::{TunCoreFlowControl, build_netstack},
};

use super::support::{
    GROUP_A_PSK, MockSsServer, NODE_B_PSK, SERVER_PSK, build_pipeline, start_direct_tcp_server,
    start_direct_udp_server, temp_dir,
};
use super::tun_harness::{RecordingUdpObserver, TunTestHarness, build_ipv4_tcp};

async fn verify_tun_tcp_routing(
    harness: &TunTestHarness,
    pipeline: &CorePipeline,
    direct_tcp: SocketAddr,
    direct_tcp_hits: &AtomicUsize,
    mock_ss: &MockSsServer,
) {
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let fake_direct = pipeline.fake_ips().get_ip("direct-tun.local.test", RecordType::A).unwrap();
    let fake_reject = pipeline.fake_ips().get_ip("reject.example.test", RecordType::A).unwrap();
    let (reply, _, cli_seq, srv_nxt) = harness.tcp_connect_and_exchange(SocketAddr::new(client_ip, 30001), SocketAddr::new(fake_direct, direct_tcp.port()), b"tun-direct").await.unwrap();
    assert_eq!(reply, b"direct-tcp:tun-direct");
    harness.tx.send(build_ipv4_tcp(SocketAddr::new(client_ip, 30001), SocketAddr::new(fake_direct, direct_tcp.port()), cli_seq, srv_nxt, 0x11, &[])).unwrap();

    assert!(harness.tcp_connect_and_exchange(SocketAddr::new(client_ip, 30002), SocketAddr::new(fake_reject, 443), b"blocked").await.is_err());
    assert_eq!((direct_tcp_hits.load(Ordering::Relaxed), mock_ss.ss_count()), (1, 0));

    let fake_tcp_a = pipeline.fake_ips().get_ip("tcp-a.example.test", RecordType::A).unwrap();
    let fake_tcp_b = pipeline.fake_ips().get_ip("tcp-b.example.test", RecordType::A).unwrap();
    let (ss_a, _, _, _) = harness.tcp_connect_and_exchange(SocketAddr::new(client_ip, 30003), SocketAddr::new(fake_tcp_a, 443), b"tun-a-plain-tcp-payload\n").await.unwrap();
    assert_eq!(ss_a, b"ss-tcp:GroupA:tcp-a.example.test:443:tun-a-plain-tcp-payload\n");
    let (ss_b, _, _, _) = harness.tcp_connect_and_exchange(SocketAddr::new(client_ip, 30004), SocketAddr::new(fake_tcp_b, 8443), b"tun-b-plain-tcp-payload\n").await.unwrap();
    assert_eq!(ss_b, b"ss-tcp:NodeB:tcp-b.example.test:8443:tun-b-plain-tcp-payload\n");
}

async fn verify_tun_udp_sharing_and_single_close(
    harness: &TunTestHarness,
    pipeline: &CorePipeline,
    direct_udp: SocketAddr,
    direct_udp_hits: &AtomicUsize,
) {
    let fake_direct = pipeline.fake_ips().get_ip("direct-tun.local.test", RecordType::A).unwrap();
    let fake_udp_a = pipeline.fake_ips().get_ip("udp-a.example.test", RecordType::A).unwrap();
    let fake_udp_b = pipeline.fake_ips().get_ip("udp-b.example.test", RecordType::A).unwrap();
    let fake_udp_nodeb = pipeline.fake_ips().get_ip("udp-nodeb.example.test", RecordType::A).unwrap();
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 41000);

    let direct_dst = SocketAddr::new(fake_direct, direct_udp.port());
    let mut direct_rx = harness.subscribe(17, client, direct_dst);
    harness.send_udp(client, direct_dst, b"u-direct");
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.unwrap().unwrap().payload, b"direct-udp:u-direct");
    assert_eq!(direct_udp_hits.load(Ordering::Relaxed), 1);

    let (dst_a, dst_b, dst_nb) = (SocketAddr::new(fake_udp_a, 5353), SocketAddr::new(fake_udp_b, 5354), SocketAddr::new(fake_udp_nodeb, 5355));
    let (mut rx_a, mut rx_b, mut rx_nb) = (harness.subscribe(17, client, dst_a), harness.subscribe(17, client, dst_b), harness.subscribe(17, client, dst_nb));
    harness.send_udp(client, dst_a, b"one");
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx_a.recv()).await.unwrap().unwrap().payload, b"ss-udp:GroupA:udp-a.example.test:5353:one");
    harness.send_udp(client, dst_b, b"two");
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await.unwrap().unwrap().payload, b"ss-udp:GroupA:udp-b.example.test:5354:two");
    harness.send_udp(client, dst_nb, b"three");
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx_nb.recv()).await.unwrap().unwrap().payload, b"ss-udp:NodeB:udp-nodeb.example.test:5355:three");

    let snap = pipeline.tracker().snapshot();
    let udp_a_id = snap.connections.iter().find(|c| c.inbound_type == InboundType::Tun && c.network == NetworkType::Udp && c.host == "udp-a.example.test").unwrap().id;
    assert!(pipeline.tracker().close_connection(udp_a_id));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!pipeline.tracker().snapshot().connections.iter().any(|c| c.id == udp_a_id));

    harness.send_udp(client, dst_b, b"still-alive");
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await.unwrap().unwrap().payload, b"ss-udp:GroupA:udp-b.example.test:5354:still-alive");
}

async fn verify_tun_close_all(harness: &TunTestHarness, pipeline: &CorePipeline) {
    let fake_hold = pipeline.fake_ips().get_ip("hold-tun.example.test", RecordType::A).unwrap();
    let (greeting, mut hold_rx, _, _) = harness.tcp_connect_and_exchange(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30009), SocketAddr::new(fake_hold, 9001), b"hold-tun-plain-tcp-payload").await.unwrap();
    assert_eq!(greeting, b"hold-ack");
    assert!(pipeline.tracker().close_all_connections() >= 2);
    let closed_hold = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(pkt) = hold_rx.recv().await {
            if (pkt.tcp_flags & 0x05) != 0 { return true; }
        }
        false
    }).await.unwrap();
    assert!(closed_hold);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(pipeline.tracker().snapshot().connections.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_tcp_and_udp_pipeline_routing_shared_physical_close_and_close_all() {
    let mock_ss = MockSsServer::start().await;
    let (direct_tcp, direct_tcp_hits, direct_tcp_shutdown) = start_direct_tcp_server().await;
    let (direct_udp, direct_udp_hits, direct_udp_shutdown) = start_direct_udp_server().await;
    let dir = temp_dir("tun");
    let rule_yaml = "rules:\n  - DOMAIN,direct-tun.local.test,DIRECT\n  - DOMAIN,tcp-a.example.test,GroupA\n  - DOMAIN,tcp-b.example.test,NodeB\n  - DOMAIN,hold-tun.example.test,GroupA\n  - DOMAIN,udp-a.example.test,GroupA\n  - DOMAIN,udp-b.example.test,GroupA\n  - DOMAIN,udp-nodeb.example.test,NodeB\n  - DOMAIN,reject.example.test,REJECT\n  - DOMAIN,drop.example.test,REJECT-DROP\n  - MATCH,REJECT\n";
    let mut hosts = HashMap::new();
    hosts.insert("direct-tun.local.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pipeline = build_pipeline(&dir, rule_yaml, RoutingMode::Rule, mock_ss.endpoint, hosts);

    let netstack = build_netstack(1500).unwrap();
    let runner_task = tokio::spawn(async move { let _ = netstack.runner.await; });
    let (stop_tx, stop_rx) = watch::channel(false);
    let core_control = TunCoreFlowControl::new(SsProxyConfig::with_user_psks(mock_ss.endpoint, SERVER_PSK, [("GroupA".to_owned(), GROUP_A_PSK.to_owned()), ("NodeB".to_owned(), NODE_B_PSK.to_owned())]));
    let observer = Arc::new(RecordingUdpObserver { events: mpsc::unbounded_channel().0 });
    let tun_task = tokio::spawn(run_tun_inbound(netstack.tcp, netstack.udp, pipeline.clone(), TunSessionContext::new(TunSessionId::new(), stop_rx), core_control, Some(observer)));
    let harness = TunTestHarness::spawn(netstack.stack);

    verify_tun_tcp_routing(&harness, &pipeline, direct_tcp, &direct_tcp_hits, &mock_ss).await;
    verify_tun_udp_sharing_and_single_close(&harness, &pipeline, direct_udp, &direct_udp_hits).await;
    verify_tun_close_all(&harness, &pipeline).await;

    let _ = stop_tx.send(true);
    let _ = tun_task.await;
    pipeline.shutdown().await;
    drop(harness);
    runner_task.abort();
    let _ = direct_tcp_shutdown.send(true);
    let _ = direct_udp_shutdown.send(true);
    mock_ss.shutdown().await;
}
