use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::SinkExt;
use smoltcp::wire::Ipv4Packet;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

use super::super::test_support::{
    CollectObserver, SERVER_PSK, USER_A_PSK, encode_ipv4_udp_packet,
    sample_quic_initial_datagram, start_multi_user_ss_udp_server,
};
use super::super::{lock, run_udp_forwarder};
use super::*;
use crate::pipeline::CorePipeline;
use crate::routing::{RoutingMode, RoutingPaths};
use crate::{SsProxyConfig, TunSessionContext, TunSessionId};

#[tokio::test(start_paused = true)]
async fn icmp_rate_limiter_and_reject_log_limiter_enforce_distinct_granularity() {
    let client_a1: SocketAddr = "198.18.0.1:50001".parse().unwrap();
    let client_a2: SocketAddr = "198.18.0.1:50002".parse().unwrap();
    let server: SocketAddr = "198.18.0.55:443".parse().unwrap();

    let mut icmp_limiter = IcmpRateLimiter::new();
    let t0 = Instant::now();
    assert!(icmp_limiter.allow(client_a1, server, t0));
    assert!(icmp_limiter.allow(client_a1, server, t0 + Duration::from_millis(10)));
    assert!(!icmp_limiter.allow(client_a1, server, t0 + Duration::from_millis(20)));
    assert!(icmp_limiter.allow(client_a2, server, t0 + Duration::from_millis(20)));
    assert!(icmp_limiter.allow(client_a2, server, t0 + Duration::from_millis(30)));
    assert!(!icmp_limiter.allow(client_a2, server, t0 + Duration::from_millis(40)));
    tokio::time::advance(Duration::from_millis(100)).await;
    assert!(icmp_limiter.allow(client_a1, server, Instant::now()));

    let mut log_limiter = RejectLogRateLimiter::new();
    let t1 = Instant::now();
    assert!(log_limiter.allow(client_a1.ip(), server, t1));
    assert!(!log_limiter.allow(client_a2.ip(), server, t1 + Duration::from_millis(500)));
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(log_limiter.allow(client_a2.ip(), server, Instant::now()));
}

async fn verify_fake_ip_and_reject_icmp<S>(
    stack_sink: &mut S,
    icmp_rx: &mut mpsc::Receiver<Vec<u8>>,
    fake_ip: std::net::Ipv4Addr,
    fake_dst: SocketAddr,
    reject_dst: SocketAddr,
) where
    S: futures_util::Sink<Vec<u8>> + Unpin,
    <S as futures_util::Sink<Vec<u8>>>::Error: std::fmt::Debug,
{
    let (c1, c2): (SocketAddr, SocketAddr) = ("198.18.0.1:51001".parse().unwrap(), "198.18.0.1:51002".parse().unwrap());
    let quic = sample_quic_initial_datagram();
    stack_sink.send(encode_ipv4_udp_packet(c1, fake_dst, &quic)).await.unwrap();
    let icmp_fake = timeout(Duration::from_secs(2), icmp_rx.recv()).await.unwrap().unwrap();
    assert_eq!(Ipv4Packet::new_checked(&icmp_fake).unwrap().src_addr(), fake_ip);
    assert_eq!(crate::tun::extract_icmp_port_unreachable_udp_client(&icmp_fake), Some(fake_dst));

    for _ in 0..3 {
        stack_sink.send(encode_ipv4_udp_packet(c1, reject_dst, b"reject-me")).await.unwrap();
    }
    for _ in 0..2 {
        let pkt = timeout(Duration::from_secs(2), icmp_rx.recv()).await.unwrap().unwrap();
        assert_eq!(crate::tun::extract_icmp_port_unreachable_udp_client(&pkt), Some(reject_dst));
    }
    assert!(timeout(Duration::from_millis(40), icmp_rx.recv()).await.is_err());

    stack_sink.send(encode_ipv4_udp_packet(c2, reject_dst, b"reject-p2")).await.unwrap();
    let r_p2 = timeout(Duration::from_secs(2), icmp_rx.recv()).await.unwrap().unwrap();
    assert_eq!(crate::tun::extract_icmp_port_unreachable_udp_client(&r_p2), Some(reject_dst));
}

async fn verify_drop_events_and_direct_unblocked_quic<S>(
    stack_sink: &mut S,
    icmp_rx: &mut mpsc::Receiver<Vec<u8>>,
    observer: &CollectObserver,
    pipeline: &CorePipeline,
    fake_dst: SocketAddr,
) where
    S: futures_util::Sink<Vec<u8>> + Unpin,
    <S as futures_util::Sink<Vec<u8>>>::Error: std::fmt::Debug,
{
    let c1: SocketAddr = "198.18.0.1:51001".parse().unwrap();
    let (drop_dst, dns_dst): (SocketAddr, SocketAddr) = ("203.0.113.20:443".parse().unwrap(), "198.18.0.2:53".parse().unwrap());
    let quic = sample_quic_initial_datagram();
    stack_sink.send(encode_ipv4_udp_packet(c1, drop_dst, b"drop-me")).await.unwrap();
    stack_sink.send(encode_ipv4_udp_packet(c1, dns_dst, &quic)).await.unwrap();
    assert!(timeout(Duration::from_millis(80), icmp_rx.recv()).await.is_err());

    let events = lock(&observer.0).clone();
    assert!(events.iter().any(|e| matches!(e, UdpFlowEvent::Packet { path: UdpFlowPath::Dropped, decision, .. } if decision.original.destination == dns_dst)));
    assert!(events.iter().any(|e| matches!(e, UdpFlowEvent::Packet { path: UdpFlowPath::Dropped, decision, .. } if decision.original.destination == drop_dst)));
    assert!(pipeline.tracker().snapshot().connections.is_empty());

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 256];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..len], peer).await.unwrap();
    });
    stack_sink.send(encode_ipv4_udp_packet(c1, echo_addr, &quic)).await.unwrap();
    timeout(Duration::from_secs(2), echo_task).await.unwrap().unwrap();

    pipeline.set_block_quic_proxy(false);
    let (ss_endpoint, key_a, _, seen_keys, ss_task) = start_multi_user_ss_udp_server().await;
    pipeline.update_ss_proxy(SsProxyConfig::with_user_psks(ss_endpoint, SERVER_PSK, [("ProxyNode".to_owned(), USER_A_PSK.to_owned())])).unwrap();
    stack_sink.send(encode_ipv4_udp_packet(c1, fake_dst, &quic)).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while !lock(&seen_keys).contains(&key_a) { tokio::time::sleep(Duration::from_millis(10)).await; }
    }).await.unwrap();
    assert!(timeout(Duration::from_millis(60), icmp_rx.recv()).await.is_err());
    ss_task.abort();
}

#[tokio::test]
async fn udp_forwarder_injects_icmp_for_reject_and_quic_block_preserves_fake_ip_and_respects_drop() {
    use futures_util::StreamExt;
    let dir = std::env::temp_dir().join(format!("vague_udp_icmp_policy_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::write(&paths.rule_yaml, "rules:\n  - DOMAIN,quic-proxy.example,ProxyNode\n  - IP-CIDR,203.0.113.10/32,REJECT\n  - IP-CIDR,203.0.113.20/32,REJECT-DROP\n  - MATCH,DIRECT\n").unwrap();

    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let IpAddr::V4(fake_ip) = pipeline.fake_ips().get_ip("quic-proxy.example", crate::dns::RecordType::A).unwrap() else {
        panic!("预期返回 IPv4 Fake-IP");
    };
    let fake_dst = SocketAddr::new(IpAddr::V4(fake_ip), 443);
    let reject_dst: SocketAddr = "203.0.113.10:443".parse().unwrap();

    let parts = crate::tun::build_netstack(1500).unwrap();
    let runner_task = tokio::spawn(parts.runner);
    let (mut stack_sink, _) = parts.stack.split();
    let (udp_rx, udp_tx) = parts.udp.split();
    let (icmp_tx, mut icmp_rx) = mpsc::channel::<Vec<u8>>(32);
    let (started_tx, started_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let (_, ss_rx) = watch::channel(0_u64);
    let observer = Arc::new(CollectObserver(Mutex::new(Vec::new())));
    let forwarder = tokio::spawn(run_udp_forwarder(udp_rx, udp_tx, pipeline.clone(), ss_rx, TunSessionContext::new(TunSessionId::test_id(200), stop_rx), Some(observer.clone()), None, Some(icmp_tx), started_tx));
    started_rx.await.unwrap();

    verify_fake_ip_and_reject_icmp(&mut stack_sink, &mut icmp_rx, fake_ip, fake_dst, reject_dst).await;
    verify_drop_events_and_direct_unblocked_quic(&mut stack_sink, &mut icmp_rx, &observer, &pipeline, fake_dst).await;

    stop_tx.send_replace(true);
    forwarder.await.unwrap().unwrap();
    runner_task.abort();
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
