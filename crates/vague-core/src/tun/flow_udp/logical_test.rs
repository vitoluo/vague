use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};
use vague_platform::socket_process::LocalUdpEndpoints;

use super::super::forward::{UDP_LIVENESS_GRACE, run_udp_forwarder_with};
use super::super::test_support::{
    MemorySender, SERVER_PSK, StubUdpOps, USER_A_PSK, USER_B_PSK, direct_decision, proxy_decision,
    send_packet, start_multi_user_ss_udp_server, test_session,
};
use super::*;
use crate::SsProxyConfig;
use crate::dns::FakeIpManager;
use crate::outbound::SsOutbound;
use crate::routing::RouteAction;
use crate::tracker::{ConnectionTracker, InboundType, NetworkType};

#[tokio::test]
async fn same_source_shares_physical_association_and_close_by_id_does_not_kill_sibling() {
    let (ss_endpoint, key_a, key_b, seen_keys, ss_task) = start_multi_user_ss_udp_server().await;
    let ss_outbound = SsOutbound::new(SsProxyConfig::with_user_psks(
        ss_endpoint, SERVER_PSK, [("GroupA".to_owned(), USER_A_PSK.to_owned()), ("NodeB".to_owned(), USER_B_PSK.to_owned())],
    )).unwrap();
    let tracker = Arc::new(ConnectionTracker::new());
    let (source, d1, d2, db): (SocketAddr, SocketAddr, SocketAddr, SocketAddr) = (
        "198.18.0.1:51000".parse().unwrap(), "1.1.1.1:5353".parse().unwrap(),
        "8.8.8.8:5353".parse().unwrap(), "9.9.9.9:5353".parse().unwrap(),
    );
    let (dec_1, dec_2, dec_b) = (proxy_decision(source, d1, "GroupA"), proxy_decision(source, d2, "GroupA"), proxy_decision(source, db, "NodeB"));
    let ops = Arc::new(StubUdpOps::new([dec_1.clone(), dec_2.clone(), dec_b.clone()], Arc::new(FakeIpManager::default()), Arc::clone(&tracker), Some(ss_outbound)));
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: sent_tx }), ops.clone(), session, None, UdpLimits::default())));

    for (dec, msg) in [(&dec_1, b"hello-1".as_slice()), (&dec_2, b"hello-2"), (&dec_b, b"hello-b")] {
        send_packet(&flows, &ops, dec, msg).await.unwrap();
    }
    for _ in 0..3 {
        assert!(timeout(Duration::from_secs(2), sent_rx.recv()).await.unwrap().unwrap().payload.starts_with(b"echo:hello-"));
    }
    {
        let keys = seen_keys.lock().unwrap();
        assert!(keys.contains(&key_a) && keys.contains(&key_b));
        let guard = lock(&flows);
        assert_eq!((guard.logical.len(), guard.physical.len()), (3, 2));
        let phys = guard.physical.iter().find(|(k, _)| matches!(&k.outbound, UdpOutboundKey::Proxy { target_name, .. } if target_name == "GroupA")).unwrap().1;
        assert_eq!(phys.ref_count.load(Ordering::Acquire), 2);
    }

    let snap = tracker.snapshot();
    let conn_1 = snap.connections.iter().find(|c| c.destination_ip == Some(d1.ip())).unwrap();
    assert_eq!((conn_1.inbound_type, conn_1.network, conn_1.outbound.as_str(), conn_1.upload_bytes, conn_1.download_bytes), (InboundType::Tun, NetworkType::Udp, "GroupA", 7, 12));
    assert!(tracker.close_connection(conn_1.id));
    assert_eq!(lock(&flows).logical.len(), 2);

    send_packet(&flows, &ops, &dec_2, b"second-2").await.unwrap();
    let pkt = timeout(Duration::from_secs(2), sent_rx.recv()).await.unwrap().unwrap();
    assert_eq!((pkt.source, pkt.payload), (d2, b"echo:second-2".to_vec()));
    assert_eq!(tracker.close_all_connections(), 2);
    tokio::task::yield_now().await;
    {
        let guard = lock(&flows);
        assert!(guard.logical.is_empty() && guard.physical.is_empty());
    }
    let cleanup = lock(&flows).stop();
    cleanup.finish();
    tracker.shutdown();
    ss_task.abort();
}

async fn verify_tiered_idle_timeout(flows: &Arc<Mutex<UdpFlows>>, ops: &Arc<StubUdpOps>, target_port: u16) {
    let cleanup = lock(flows).stop();
    cleanup.finish();
    let (probe_src, bidi_src): (SocketAddr, SocketAddr) = ("198.18.0.1:53001".parse().unwrap(), "198.18.0.1:53002".parse().unwrap());
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);
    send_packet(flows, ops, &direct_decision(probe_src, dst, true), b"p").await.unwrap();
    send_packet(flows, ops, &direct_decision(bidi_src, dst, true), b"b").await.unwrap();
    let base = Instant::now();
    let cleanup_31 = {
        let mut g = lock(flows);
        let mut p_key = None;
        for (k, flow) in &g.logical {
            if k.source == bidi_src { flow.has_inbound.store(true, Ordering::Release); } else { p_key = Some(k.clone()); }
        }
        let c = g.reap_idle_at(base + Duration::from_secs(31));
        assert_eq!(g.logical.len(), 1);
        assert!(!g.logical.contains_key(&p_key.unwrap()));
        c
    };
    cleanup_31.finish();
    let cleanup_61 = lock(flows).reap_idle_at(base + Duration::from_secs(61));
    {
        let guard = lock(flows);
        assert!(guard.logical.is_empty() && guard.physical.is_empty());
    }
    cleanup_61.finish();
}

#[tokio::test]
async fn lru_eviction_enforces_per_source_128_and_global_4096_and_tiered_idle_timeout() {
    let direct_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_port = direct_server.local_addr().unwrap().port();
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None));
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: mpsc::unbounded_channel().0 }), ops.clone(), session, None, UdpLimits::default())));

    let hot_source: SocketAddr = "198.18.0.1:52000".parse().unwrap();
    for i in 1..=129_u16 {
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port.saturating_add(i));
        send_packet(&flows, &ops, &direct_decision(hot_source, dst, true), b"x").await.unwrap();
    }
    let evicted = LogicalKey {
        source: hot_source,
        target: LogicalTargetKey::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port.saturating_add(1))),
        outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 },
    };
    {
        let guard = lock(&flows);
        assert_eq!(guard.per_source_lru[&hot_source].len(), super::super::MAX_UDP_FLOWS_PER_SOURCE);
        assert!(!guard.logical.contains_key(&evicted));
    }

    verify_tiered_idle_timeout(&flows, &ops, target_port).await;

    for s in 0..33_u16 {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 54000 + s);
        for d_idx in 0..125_u16 {
            let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000 + d_idx);
            send_packet(&flows, &ops, &direct_decision(src, dst, true), b"g").await.unwrap();
        }
    }
    {
        let guard = lock(&flows);
        assert_eq!((guard.logical.len(), guard.global_lru.len()), (super::super::MAX_UDP_FLOWS_TOTAL, super::super::MAX_UDP_FLOWS_TOTAL));
    }
    let cleanup = lock(&flows).stop();
    cleanup.finish();
    tracker.shutdown();
}

#[tokio::test]
async fn continuous_downlink_without_uplink_expires_at_15s_cap() {
    let (source, dst): (SocketAddr, SocketAddr) = ("198.18.0.1:43001".parse().unwrap(), "127.0.0.1:443".parse().unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None));
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: mpsc::unbounded_channel().0 }), ops.clone(), session, None, UdpLimits::default())));

    send_packet(&flows, &ops, &direct_decision(source, dst, false), b"hello").await.unwrap();
    let key = LogicalKey { source, target: LogicalTargetKey::Ip(dst), outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 } };
    let created_at = lock(&flows).logical[&key].created_at;

    assert!(lock(&flows).lookup_active_logical(&key, created_at + Duration::from_secs(14)).is_some());
    let cleanup = {
        let mut g = lock(&flows);
        assert!(g.lookup_active_logical(&key, created_at + Duration::from_secs(15)).is_none());
        g.reap_idle_at(created_at + Duration::from_secs(15))
    };
    cleanup.finish();
    assert!(lock(&flows).logical.is_empty() && tracker.snapshot().connections.is_empty());
    tracker.shutdown();
}

#[tokio::test]
async fn icmp_port_unreachable_and_missing_local_udp_socket_reap_flows() {
    let (src_icmp, src_live, dst): (SocketAddr, SocketAddr, SocketAddr) = (
        "198.18.0.1:44001".parse().unwrap(), "198.18.0.1:44002".parse().unwrap(), "127.0.0.1:443".parse().unwrap(),
    );
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None));
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: mpsc::unbounded_channel().0 }), ops.clone(), session, None, UdpLimits::default())));

    send_packet(&flows, &ops, &direct_decision(src_icmp, dst, false), b"p1").await.unwrap();
    send_packet(&flows, &ops, &direct_decision(src_live, dst, false), b"p2").await.unwrap();
    let c1 = lock(&flows).close_by_source_endpoint(src_icmp);
    c1.finish();
    assert_eq!((lock(&flows).logical.len(), tracker.snapshot().connections.len()), (1, 1));

    let base = lock(&flows).logical.values().next().unwrap().last_uplink_instant();
    let empty = LocalUdpEndpoints::default();
    let c2 = lock(&flows).reap_missing_local_sockets(&empty, base + Duration::from_secs(1), UDP_LIVENESS_GRACE);
    c2.finish();
    assert_eq!(lock(&flows).logical.len(), 1);
    let alive = LocalUdpEndpoints::from_endpoints([(IpAddr::V4(Ipv4Addr::UNSPECIFIED), src_live.port())]);
    let c3 = lock(&flows).reap_missing_local_sockets(&alive, base + Duration::from_secs(3), UDP_LIVENESS_GRACE);
    c3.finish();
    assert_eq!(lock(&flows).logical.len(), 1);
    let c4 = lock(&flows).reap_missing_local_sockets(&empty, base + Duration::from_secs(3), UDP_LIVENESS_GRACE);
    c4.finish();
    assert!(lock(&flows).logical.is_empty() && tracker.snapshot().connections.is_empty());

    let (icmp_tx, icmp_rx) = mpsc::channel(8);
    let (_stack, udp_rx) = {
        let parts = crate::tun::build_netstack(1500).unwrap();
        ((parts.stack, parts.runner), parts.udp.split().0)
    };
    let (started_tx, started_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    ops.set_local_udp_endpoints(Err(io::Error::other("simulated enum error")));
    let forwarder = tokio::spawn(run_udp_forwarder_with(
        udp_rx, Arc::new(MemorySender { sent: mpsc::unbounded_channel().0 }), ops, watch::channel(0).1,
        TunSessionContext::new(stop_rx), None, Some(icmp_rx), None, UdpLimits::default(), started_tx,
    ));
    started_rx.await.unwrap();
    icmp_tx.send(src_icmp).await.unwrap();
    stop_tx.send_replace(true);
    forwarder.await.unwrap().unwrap();
    tracker.shutdown();
}

#[tokio::test]
async fn fake_ipv6_direct_udp_keys_follow_resolved_ipv4_candidate_and_reuse_active_flow() {
    let source: SocketAddr = "[2001:2::1]:45001".parse().unwrap();
    let tracker = Arc::new(ConnectionTracker::new());
    let fake_ips = Arc::new(FakeIpManager::default());
    let fake_v6 = fake_ips
        .get_ip("dual-udp.example", crate::dns::RecordType::Aaaa)
        .unwrap();
    let fake_dst = SocketAddr::new(fake_v6, 443);
    let ops = Arc::new(StubUdpOps::new(
        Vec::new(),
        Arc::clone(&fake_ips),
        Arc::clone(&tracker),
        None,
    ));
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(
        Arc::new(MemorySender {
            sent: mpsc::unbounded_channel().0,
        }),
        ops.clone(),
        session,
        None,
        UdpLimits::default(),
    )));

    let mut decision = direct_decision(source, fake_dst, false);
    decision.fake_ip = Some(fake_v6);
    decision.decision.resolved_ips.clear();
    decision.target = crate::outbound::OutboundTarget::Domain {
        host: "dual-udp.example".to_owned(),
        port: 443,
    };

    // StubUdpOps::resolve_fake_ips 返回 127.0.0.1（IPv4），物理键与逻辑键应按 IPv4 构建。
    let now = Instant::now();
    let (phys1, log1, cands1) =
        super::super::forward::prepare_fake_direct_keys_for_test(&flows, ops.as_ref(), 1, &decision, "dual-udp.example", now)
            .await
            .unwrap();
    assert_eq!(cands1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert_eq!(
        *lock(&ops.last_lookup_ip),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(ops.resolve_fake_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        phys1.outbound,
        UdpOutboundKey::Direct {
            ipv4: true,
            interface_index: 7,
        }
    );
    assert_eq!(log1.outbound, phys1.outbound);

    // 登记活跃流后，再次查找应复用原键与缓存候选且不重调 resolve_fake_ips。
    let initial_session = Some(ops.open_udp(&RouteAction::Direct).await.unwrap());
    let (prepared, cleanup) = lock(&flows)
        .prepare_forward(&flows, &decision, UdpFlowPath::Direct, phys1.clone(), log1.clone(), initial_session, cands1, now)
        .unwrap();
    cleanup.finish();
    drop(prepared);

    let (phys2, log2, cands2) =
        super::super::forward::prepare_fake_direct_keys_for_test(&flows, ops.as_ref(), 2, &decision, "dual-udp.example", now)
            .await
            .unwrap();
    assert_eq!((phys2, log2), (phys1, log1));
    assert_eq!(cands2, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert_eq!(ops.resolve_fake_calls.load(Ordering::Relaxed), 1);

    // 清理测试创建的物理关联与连接追踪。
    let stop_cleanup = lock(&flows).stop();
    stop_cleanup.finish();
    tracker.shutdown();
}
