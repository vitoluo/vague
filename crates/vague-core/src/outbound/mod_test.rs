use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::*;
use crate::SsProxyConfig;
use crate::routing::{DomainResolver, IpFamily, ResolveFuture, RouteAction};

struct CountingLoopbackResolver {
    calls: AtomicUsize,
}

impl CountingLoopbackResolver {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

impl DomainResolver for CountingLoopbackResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

fn test_outbound() -> (Outbound, Arc<CountingLoopbackResolver>) {
    let resolver = Arc::new(CountingLoopbackResolver::new());
    let direct = DirectOutbound::system(resolver.clone());
    let ss_config = SsProxyConfig::with_user_psks(
        SocketAddr::from(([127, 0, 0, 1], 1)),
        "EREREREREREREREREREREQ==",
        [("GLOBAL".to_owned(), "FREREREREREREREREREREQ==".to_owned())],
    );
    let ss = SsOutbound::new(ss_config).unwrap();
    (Outbound::new(direct, ss), resolver)
}

#[test]
fn outbound_target_validates_domain_length() {
    assert!(OutboundTarget::domain("", 443).is_err());
    assert!(OutboundTarget::domain("a".repeat(256), 443).is_err());
    assert_eq!(
        OutboundTarget::domain("a".repeat(255), 443).unwrap().port(),
        443
    );
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(OutboundTarget::from(addr).port(), 8080);
}

#[test]
fn outbound_error_distinguishes_reject_drop_and_unknown_proxy() {
    assert!(OutboundError::Rejected.is_rejected());
    assert!(!OutboundError::Rejected.is_dropped());
    assert_eq!(
        OutboundError::Rejected.into_io_error().kind(),
        io::ErrorKind::ConnectionRefused
    );

    assert!(OutboundError::Dropped.is_dropped());
    assert!(!OutboundError::Dropped.is_rejected());
    assert_eq!(
        OutboundError::Dropped.into_io_error().kind(),
        io::ErrorKind::ConnectionAborted
    );

    let unknown = OutboundError::UnknownProxyTarget("MissingGroup".to_owned());
    assert_eq!(unknown.into_io_error().kind(), io::ErrorKind::NotFound);
}

#[tokio::test]
async fn outbound_dispatches_all_route_actions_for_tcp_and_udp() {
    let (outbound, resolver) = test_outbound();

    assert!(matches!(
        outbound
            .connect_tcp(
                &RouteAction::Reject,
                OutboundTarget::domain("example.com", 443).unwrap(),
                &[],
                None,
            )
            .await,
        Err(OutboundError::Rejected)
    ));
    assert!(matches!(
        outbound
            .connect_tcp(
                &RouteAction::RejectDrop,
                OutboundTarget::domain("example.com", 443).unwrap(),
                &[],
                None,
            )
            .await,
        Err(OutboundError::Dropped)
    ));
    assert!(matches!(
        outbound.open_udp(&RouteAction::Reject).await,
        Err(OutboundError::Rejected)
    ));
    assert!(matches!(
        outbound.open_udp(&RouteAction::RejectDrop).await,
        Err(OutboundError::Dropped)
    ));

    // 未知代理目标禁止回退 GLOBAL。
    let proxy_err = outbound
        .connect_tcp(
            &RouteAction::Proxy("MissingGroup".to_owned()),
            OutboundTarget::domain("example.com", 443).unwrap(),
            &[],
            None,
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        proxy_err,
        OutboundError::UnknownProxyTarget(ref target) if target == "MissingGroup"
    ));

    // 直连 TCP 经内部解析器连接本地测试服务端。
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_server = tokio::spawn(async move {
        let (mut socket, _) = tcp_listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        socket.write_all(b"pong").await.unwrap();
    });
    let mut stream = outbound
        .connect_tcp(
            &RouteAction::Direct,
            OutboundTarget::domain("nonexistent.invalid", tcp_port).unwrap(),
            &[],
            Some(IpFamily::V4),
        )
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    stream.close().await.unwrap();
    tcp_server.await.unwrap();

    // 直连 UDP 经预解析 IP 直接发包，不再次调用解析器。
    let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_server.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 32];
        let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"hello");
        udp_server.send_to(b"world", peer).await.unwrap();
    });
    let udp_session = outbound.open_udp(&RouteAction::Direct).await.unwrap();
    assert!(udp_session.local_addr().unwrap().is_none());
    udp_session
        .send(
            OutboundTarget::domain("cached.invalid", udp_port).unwrap(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            Some(IpFamily::V4),
            b"hello",
        )
        .await
        .unwrap();
    assert!(udp_session.local_addr().unwrap().is_some());
    let datagram = udp_session.recv().await.unwrap();
    assert_eq!(datagram.payload.as_ref(), b"world");
    udp_session.close().await.unwrap();
    udp_task.await.unwrap();

    // 仅 TCP 解析调用了 1 次 DomainResolver，UDP 因命中 resolved_ips 未重复解析。
    assert_eq!(resolver.calls.load(Ordering::Acquire), 1);
}
