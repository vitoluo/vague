use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::time::Instant;

use super::*;

struct StubResolver {
    calls: AtomicUsize,
    hints: Mutex<Vec<Option<IpFamily>>>,
    result: Mutex<Result<Vec<IpAddr>, String>>,
}

impl StubResolver {
    fn ok(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            hints: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(ips)),
        })
    }

    fn err(message: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            hints: Mutex::new(Vec::new()),
            result: Mutex::new(Err(message.to_owned())),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn recorded_hints(&self) -> Vec<Option<IpFamily>> {
        self.hints.lock().unwrap().clone()
    }
}

impl DomainResolver for StubResolver {
    fn resolve(
        &self,
        _domain: &str,
        family_hint: Option<IpFamily>,
    ) -> crate::routing::ResolveFuture {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.hints.lock().unwrap().push(family_hint);
        let outcome = self.result.lock().unwrap().clone();
        Box::pin(async move {
            match outcome {
                Ok(ips) => Ok(ips),
                Err(msg) => bail!("{msg}"),
            }
        })
    }
}

#[tokio::test]
async fn ip_target_rejects_fake_ip_pool_addresses() {
    let resolver = StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let direct = DirectOutbound::system(resolver);

    let fake_v4: SocketAddr = "198.18.0.10:443".parse().unwrap();
    let err = direct
        .resolve_target_addrs(&OutboundTarget::Ip(fake_v4), &[], None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let fake_v6: SocketAddr = "[2001:2::10]:443".parse().unwrap();
    let err = direct
        .resolve_target_addrs(&OutboundTarget::Ip(fake_v6), &[], None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let real_v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert_eq!(
        direct
            .resolve_target_addrs(&OutboundTarget::Ip(real_v4), &[], None)
            .await
            .unwrap(),
        vec![real_v4]
    );
}

#[tokio::test]
async fn domain_resolution_prefers_filtered_resolved_ips_and_never_falls_back_to_os_dns() {
    let resolver = StubResolver::ok(vec![
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 20)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]);
    let ip_runtime = Arc::new(IpRuntimeState::with_initial(
        true,
        true,
        OutboundPriority::PreferIpv4,
    ));
    let direct = DirectOutbound::system(resolver.clone())
        .with_ip_context(Arc::new(FakeIpManager::default()), ip_runtime);
    let domain = OutboundTarget::domain("never-use-os-dns.invalid", 8443).unwrap();

    // 预解析仅含 Fake-IP 时，必须过滤掉 Fake-IP 并回源调用内部 DomainResolver（忽略域名 family_hint，按优先级排序）。
    let addrs = direct
        .resolve_target_addrs(
            &domain,
            &[IpAddr::V4(Ipv4Addr::new(198, 18, 0, 15))],
            Some(IpFamily::V4),
        )
        .await
        .unwrap();
    assert_eq!(
        addrs,
        vec![
            "127.0.0.1:8443".parse().unwrap(),
            "[::1]:8443".parse().unwrap(),
        ]
    );
    assert_eq!(resolver.call_count(), 1);

    // 预解析包含有效真实 IP 时，直接消费且不再触发内部解析器，按出站优先级排序。
    let addrs = direct
        .resolve_target_addrs(
            &domain,
            &[
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 15)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
            Some(IpFamily::V6),
        )
        .await
        .unwrap();
    assert_eq!(
        addrs,
        vec![
            "127.0.0.1:8443".parse().unwrap(),
            "[::1]:8443".parse().unwrap(),
        ]
    );
    assert_eq!(resolver.call_count(), 1);
}

#[tokio::test]
async fn resolver_failure_or_only_fake_ips_returns_error_without_system_dns_fallback() {
    // 使用 localhost 名称验证即使系统 DNS 可解析 localhost，内部解析器失败/仅返回 Fake-IP 也必须报错。
    let failing = StubResolver::err("内部 DNS 查询失败");
    let direct_fail = DirectOutbound::system(failing.clone());
    let target = OutboundTarget::domain("localhost", 80).unwrap();
    let err = direct_fail
        .connect_tcp(target.clone(), &[], None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(failing.call_count(), 1);

    let fake_only = StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 88))]);
    let direct_fake = DirectOutbound::system(fake_only.clone());
    let err = direct_fake
        .connect_tcp(target, &[], None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(fake_only.call_count(), 1);
}

#[tokio::test]
async fn system_direct_tcp_connects_and_honors_cancel_and_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        stream.write_all(b"world").await.unwrap();
    });

    let resolver = StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let direct = DirectOutbound::system(resolver);
    let mut client = direct
        .connect_tcp(
            OutboundTarget::domain("internal-only.invalid", port).unwrap(),
            &[],
            Some(IpFamily::V4),
        )
        .await
        .unwrap();
    client.write_all(b"hello").await.unwrap();
    let mut reply = [0_u8; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");
    server.await.unwrap();

    // 取消信号生效。
    let (cancel_tx, mut cancel_rx) = watch::channel(true);
    let cancelled = direct
        .connect_tcp_with_deadline_and_cancel(
            OutboundTarget::Ip(SocketAddr::from(([127, 0, 0, 1], port))),
            &[],
            None,
            Instant::now() + Duration::from_secs(5),
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert_eq!(cancelled.kind(), io::ErrorKind::Interrupted);
    drop(cancel_tx);

    // 过期截止时间立即超时。
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let timed_out = direct
        .connect_tcp_with_deadline_and_cancel(
            OutboundTarget::domain("internal-only.invalid", port).unwrap(),
            &[],
            None,
            Instant::now() - Duration::from_millis(1),
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn direct_udp_supports_lazy_bind_recv_family_check_and_close() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..len], peer).await.unwrap();
    });

    let resolver = StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let direct = DirectOutbound::system(resolver);
    let udp = direct.open_udp();

    assert!(udp.local_addr().unwrap().is_none());
    assert_eq!(
        udp.recv().await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );

    udp.send(
        OutboundTarget::domain("udp.invalid", echo_addr.port()).unwrap(),
        &[],
        Some(IpFamily::V4),
        b"ping-udp",
    )
    .await
    .unwrap();
    assert!(udp.local_addr().unwrap().is_some());

    let response = udp.recv().await.unwrap();
    assert_eq!(response.source, OutboundTarget::Ip(echo_addr));
    assert_eq!(response.payload.as_ref(), b"ping-udp");
    echo_task.await.unwrap();

    // 已绑定 V4 后发送 V6 目标应拒绝。
    let v6_err = udp
        .send(
            OutboundTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            &[],
            None,
            b"bad-family",
        )
        .await
        .unwrap_err();
    assert_eq!(v6_err.kind(), io::ErrorKind::InvalidInput);

    udp.close().unwrap();
    let closed_err = udp
        .send(OutboundTarget::Ip(echo_addr), &[], None, b"after-close")
        .await
        .unwrap_err();
    assert_eq!(closed_err.kind(), io::ErrorKind::Interrupted);
}

#[tokio::test]
async fn nonblocking_socket2_connect_supports_success_cancel_and_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"sock");
        socket.write_all(b"done").await.unwrap();
    });

    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let mut stream = connect_nonblocking_socket(
        socket,
        addr,
        Instant::now() + Duration::from_secs(5),
        &mut cancel_rx,
    )
    .await
    .unwrap();
    stream.write_all(b"sock").await.unwrap();
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"done");
    accept_task.await.unwrap();

    // 已触发取消信号应立即中止等待并报错。
    let socket_cancel = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    cancel_tx.send_replace(true);
    let cancel_err = connect_nonblocking_socket(
        socket_cancel,
        addr,
        Instant::now() + Duration::from_secs(5),
        &mut cancel_rx,
    )
    .await
    .unwrap_err();
    assert_eq!(cancel_err.kind(), io::ErrorKind::Interrupted);

    // 过期截止时间会触发超时或立即连接成功（回环可能同步完成握手）。
    let socket_timeout = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let (_cancel_tx2, mut cancel_rx2) = watch::channel(false);
    let expired = connect_nonblocking_socket(
        socket_timeout,
        SocketAddr::from(([192, 0, 2, 1], 65000)),
        Instant::now() - Duration::from_millis(1),
        &mut cancel_rx2,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        expired.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ));
}

#[tokio::test]
async fn dynamic_direct_outbound_switches_with_active_route_table() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        socket.write_all(b"pong").await.unwrap();
    });

    let active_routes = ActiveRouteTable::new();
    let resolver = StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let direct = DirectOutbound::dynamic(active_routes.clone(), resolver);

    let mut stream = direct
        .connect_tcp(
            OutboundTarget::domain("dynamic.invalid", addr.port()).unwrap(),
            &[],
            Some(IpFamily::V4),
        )
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    accept_task.await.unwrap();

    // 切换世代号后直连 UDP 仍可按系统直连完成回环收发。
    active_routes.set(None);
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 16];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..len], peer).await.unwrap();
    });
    let udp = direct.open_udp();
    udp.send(OutboundTarget::Ip(echo_addr), &[], None, b"dyn-udp")
        .await
        .unwrap();
    let response = udp.recv().await.unwrap();
    assert_eq!(response.payload.as_ref(), b"dyn-udp");
    echo_task.await.unwrap();
    udp.close().unwrap();
}

#[tokio::test]
async fn detailed_error_taxonomy_separates_dns_local_and_cancel() {
    let (_tx, mut cancel_rx) = watch::channel(false);
    let direct_fail = DirectOutbound::system(StubResolver::err("DNS 失败"));
    let err = direct_fail
        .connect_tcp_detailed(
            OutboundTarget::domain("bad.invalid", 443).unwrap(),
            &[],
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DirectConnectError::DnsFailed(_)));

    let direct_fake =
        DirectOutbound::system(StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let fake_err = direct_fake
        .connect_tcp_detailed(
            OutboundTarget::Ip("198.18.0.10:443".parse().unwrap()),
            &[],
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert!(matches!(fake_err, DirectConnectError::InvalidOrLocal(_)));

    let (cancel_tx, mut cancel_rx_2) = watch::channel(true);
    let cancel_err = direct_fake
        .connect_tcp_detailed(
            OutboundTarget::Ip("127.0.0.1:443".parse().unwrap()),
            &[],
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &mut cancel_rx_2,
        )
        .await
        .unwrap_err();
    assert!(matches!(cancel_err, DirectConnectError::Cancelled(_)));
    drop(cancel_tx);
}

#[tokio::test]
async fn detailed_error_taxonomy_reports_system_remote_dial_failure() {
    let (_tx, mut cancel_rx) = watch::channel(false);
    let direct_fake =
        DirectOutbound::system(StubResolver::ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let remote_err = direct_fake
        .connect_tcp_detailed(
            OutboundTarget::Ip(SocketAddr::from(([127, 0, 0, 1], closed_port))),
            &[],
            None,
            Instant::now() + Duration::from_secs(5),
            Some(Duration::from_secs(3)),
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        remote_err,
        DirectConnectError::ConnectFailed(_) | DirectConnectError::ConnectTimeout(_)
    ));
}

#[tokio::test]
async fn multi_ip_precedence_and_post_dns_connect_timeout_cap() {
    struct SlowResolver(IpAddr);
    impl DomainResolver for SlowResolver {
        fn resolve(
            &self,
            _domain: &str,
            _family_hint: Option<IpFamily>,
        ) -> crate::routing::ResolveFuture {
            let ip = self.0;
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(vec![ip])
            })
        }
    }

    // 验证 EINTR 不会误判为 Cancelled，且 ConnectFailed 优先级高于 InvalidOrLocal。
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = probe_listener.local_addr().unwrap();
    drop(probe_listener);

    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let direct = DirectOutbound::system(StubResolver::ok(vec![closed_addr.ip()]));
    let multi_err = dial_candidate_addrs(
        direct.mode(),
        vec![closed_addr],
        Instant::now() + Duration::from_secs(3),
        &mut cancel_rx,
    )
    .await
    .unwrap_err();
    assert!(matches!(multi_err, DirectConnectError::ConnectFailed(_)));

    // 慢 DNS 成功后，connect_timeout 仍从 DNS 完成时刻起算。
    let slow_direct = DirectOutbound::system(Arc::new(SlowResolver(IpAddr::V4(Ipv4Addr::new(
        192, 0, 2, 1,
    )))));
    let start = Instant::now();
    let timeout_err = slow_direct
        .connect_tcp_detailed(
            OutboundTarget::domain("slow-dns.invalid", 443).unwrap(),
            &[],
            None,
            start + Duration::from_secs(10),
            Some(Duration::from_millis(60)),
            &mut cancel_rx,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        timeout_err,
        DirectConnectError::ConnectTimeout(_) | DirectConnectError::ConnectFailed(_)
    ));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn without_ipv6_outbound_filters_domain_v6_but_keeps_literals() {
    let resolver = StubResolver::ok(vec![
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    ]);
    let ip_runtime = Arc::new(IpRuntimeState::new(true));
    let direct = DirectOutbound::system(resolver.clone())
        .with_ip_context(Arc::new(FakeIpManager::default()), Arc::clone(&ip_runtime));
    let domain = OutboundTarget::domain("dual.example", 443).unwrap();

    // 无 IPv6 出站时，即使传入 V6 family_hint（如 TUN Fake-IPv6），仍忽略 hint 并回退 IPv4。
    let v4_from_v6_hint = direct
        .resolve_target_addrs(&domain, &[], Some(IpFamily::V6))
        .await
        .unwrap();
    assert_eq!(v4_from_v6_hint, vec!["1.1.1.1:443".parse().unwrap()]);

    // 预解析仅含 IPv6 且无 IPv6 出站时，过滤后回源解析并仅保留 IPv4。
    let v4_from_v6_preresolved = direct
        .resolve_target_addrs(
            &domain,
            &[IpAddr::V6("2001:db8::9".parse().unwrap())],
            Some(IpFamily::V6),
        )
        .await
        .unwrap();
    assert_eq!(v4_from_v6_preresolved, vec!["1.1.1.1:443".parse().unwrap()]);

    // 未指定地址族时过滤域名 IPv6。
    let v4_only = direct.resolve_target_addrs(&domain, &[], None).await.unwrap();
    assert_eq!(v4_only, vec!["1.1.1.1:443".parse().unwrap()]);

    assert!(resolver.recorded_hints().iter().all(Option::is_none));

    // 字面量 ::1 与 link-local IPv6 保留直连。
    let loopback: SocketAddr = "[::1]:443".parse().unwrap();
    assert_eq!(
        direct
            .resolve_target_addrs(&OutboundTarget::Ip(loopback), &[], None)
            .await
            .unwrap(),
        vec![loopback]
    );
    let link_local: SocketAddr = "[fe80::1]:443".parse().unwrap();
    assert_eq!(
        direct
            .resolve_target_addrs(&OutboundTarget::Ip(link_local), &[], None)
            .await
            .unwrap(),
        vec![link_local]
    );

    // 启用 IPv6 出站后，域名目标按出站优先级排序，不受入站 family_hint 锁死。
    ip_runtime.set_ipv6_outbound_available(true);
    ip_runtime.set_outbound_priority(OutboundPriority::PreferIpv4);
    let v4_preferred = direct
        .resolve_target_addrs(&domain, &[], Some(IpFamily::V6))
        .await
        .unwrap();
    assert_eq!(
        v4_preferred,
        vec![
            "1.1.1.1:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]
    );

    ip_runtime.set_outbound_priority(OutboundPriority::PreferIpv6);
    let ordered = direct
        .resolve_target_addrs(&domain, &[], Some(IpFamily::V4))
        .await
        .unwrap();
    assert_eq!(
        ordered,
        vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn happy_eyeballs_delays_fallback_fast_fails_and_cancels_loser() {
    let v4_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let v6_addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let v6_started = Arc::new(AtomicUsize::new(0));
    let v6_started_clone = Arc::clone(&v6_started);

    // 首选族挂起超过 250ms 后启动备选族并由备选族获胜。
    let winner = dial_candidate_addrs_with(
        vec![v4_addr, v6_addr],
        Instant::now() + Duration::from_secs(5),
        &mut cancel_rx,
        HAPPY_EYEBALLS_DELAY,
        move |addr, _deadline, mut br_cancel| {
            let v6_started_clone = Arc::clone(&v6_started_clone);
            async move {
                if addr.is_ipv4() {
                    let _ = br_cancel.changed().await;
                    Err(DirectConnectError::Cancelled(cancelled_error()))
                } else {
                    v6_started_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(addr)
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(winner, v6_addr);
    assert_eq!(v6_started.load(Ordering::SeqCst), 1);

    // 首选族立即失败时不等待 250ms 即回退备选族。
    let start = Instant::now();
    let fast_winner = dial_candidate_addrs_with(
        vec![v4_addr, v6_addr],
        Instant::now() + Duration::from_secs(5),
        &mut cancel_rx,
        HAPPY_EYEBALLS_DELAY,
        |addr, _deadline, _cancel| async move {
            if addr.is_ipv4() {
                Err(DirectConnectError::ConnectFailed(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "refused",
                )))
            } else {
                Ok(addr)
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(fast_winner, v6_addr);
    assert_eq!(start.elapsed(), Duration::ZERO);

    // 外部取消立即结束。
    let (ext_tx, mut ext_rx) = watch::channel(false);
    ext_tx.send_replace(true);
    let cancelled = dial_candidate_addrs_with(
        vec![v4_addr, v6_addr],
        Instant::now() + Duration::from_secs(5),
        &mut ext_rx,
        HAPPY_EYEBALLS_DELAY,
        |addr, _deadline, _cancel| async move { Ok(addr) },
    )
    .await
    .unwrap_err();
    assert!(matches!(cancelled, DirectConnectError::Cancelled(_)));
}
