use super::*;

struct TestBackend {
    query: Arc<dyn Fn(String, u16) -> QueryFuture + Send + Sync>,
}

impl DnsBackend for TestBackend {
    fn query(&self, qname: String, qtype: u16, _deadline: Instant) -> QueryFuture {
        (self.query)(qname, qtype)
    }
}

pub(crate) fn resolver_with_backend(
    fake_ips: Arc<FakeIpManager>,
    query: impl Fn(String, u16) -> QueryFuture + Send + Sync + 'static,
) -> DnsResolver {
    DnsResolver {
        backend: Arc::new(TestBackend {
            query: Arc::new(query),
        }),
        fake_ips,
        active_routes: ActiveRouteTable::new(),
        cache: Arc::new(DnsCache::new()),
        split_state: Arc::new(ArcSwap::from_pointee(DnsSplitState::single_server(FIXED_DNS))),
        ip_runtime: Arc::new(IpRuntimeState::default()),
    }
}

#[test]
fn formats_dns_result_fields_and_answer_records() {
    let question = [
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];
    let opt = [0, 0, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];
    let mut request_wire = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    request_wire.extend_from_slice(&question);
    request_wire.extend_from_slice(&opt);
    let request = WireMessage::parse_validated(&request_wire).unwrap();

    let mut response_wire = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1];
    response_wire.extend_from_slice(&question);
    response_wire.extend_from_slice(&[
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34,
    ]);
    response_wire.extend_from_slice(&opt);
    let upstream = "8.8.8.8:53".parse().unwrap();
    let log = format_dns_result_log(
        Some(42),
        &request,
        &response_wire,
        DnsResponseSource::Upstream(upstream),
        Duration::from_millis(12),
    )
    .unwrap();

    assert!(log.contains("flow_id=42 status=ok qname=example.com qtype=A qclass=IN"));
    assert!(log.contains("rcode=NOERROR ancount=1 edns_version=0 udp_payload_size=1232"));
    assert!(log.contains("server=8.8.8.8:53 latency_ms=12"));
    assert!(log.contains("answers=\"example.com. 300 IN A 93.184.216.34\""));
}
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use crate::dns::{DnsResolver, DnsTcpSession, FakeIpManager, TcpDnsClassifier, TcpDnsProbe};
use dnsbox::{
    Class as WireClass, Flags, Message as WireMessage, MessageBuilder, Name, NameBuf, Rtype,
    Section,
    rdata::{A, Aaaa, RData, Tsig, TsigRcode},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::UdpSocket;

fn test_resolver(fake_ips: Arc<FakeIpManager>, calls: Arc<AtomicUsize>, ttl: u32) -> DnsResolver {
    resolver_with_backend(fake_ips, move |qname, qtype| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let owner = NameBuf::from_str(&qname)?;
            let mut builder = MessageBuilder::new_vec();
            builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
            builder.push_question(&owner, Rtype::new(qtype), WireClass::IN)?;
            match qtype {
                1 => builder.push_record(
                    Section::Answer,
                    &owner,
                    WireClass::IN,
                    ttl,
                    &A::new(Ipv4Addr::new(192, 0, 2, 44)),
                )?,
                28 => builder.push_record(
                    Section::Answer,
                    &owner,
                    WireClass::IN,
                    ttl,
                    &Aaaa::new("2001:db8::44".parse().unwrap()),
                )?,
                _ => {}
            }
            Ok((FIXED_DNS, builder.finish()))
        }) as QueryFuture
    })
}

fn a_answer(wire: &[u8]) -> Ipv4Addr {
    let message = WireMessage::parse_validated(wire).unwrap();
    let answer = message.answers().next().unwrap().unwrap();
    match answer.data().unwrap() {
        RData::A(address) => address.addr,
        other => panic!("预期返回A记录，实际为{other:?}"),
    }
}

fn ordinary_request(id: u16, qname: &str) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    let name = NameBuf::from_str(qname).unwrap();
    builder
        .push_question(&name, Rtype::A, WireClass::IN)
        .unwrap();
    builder.finish()
}

fn tsig_request(id: u16, qname: &str) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    let name = NameBuf::from_str(qname).unwrap();
    builder
        .push_question(&name, Rtype::A, WireClass::IN)
        .unwrap();
    let key_name = NameBuf::from_str("key.example.").unwrap();
    let tsig = Tsig {
        algorithm: Name::ROOT,
        time_signed: 0,
        fudge: 0,
        mac: &[],
        original_id: id,
        error: TsigRcode::NOERROR,
        other: &[],
    };
    builder
        .push_record(Section::Additional, &key_name, WireClass::ANY, 0, &tsig)
        .unwrap();
    builder.finish()
}

fn tcp_frame(request: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(request.len() + 2);
    frame.extend_from_slice(&(request.len() as u16).to_be_bytes());
    frame.extend_from_slice(request);
    frame
}

async fn session_for_frame(frame: &[u8]) -> DnsTcpSession {
    let mut classifier = TcpDnsClassifier::new();
    let (mut client, mut server) = duplex(frame.len());
    client.write_all(frame).await.unwrap();
    while classifier.read_next(&mut server).await.unwrap() == TcpDnsProbe::NeedMore {}
    assert_eq!(classifier.probe(), TcpDnsProbe::Dns);
    classifier.into_dns_session().unwrap()
}

fn response_ids(mut framed: &[u8]) -> Vec<u16> {
    let mut ids = Vec::new();
    while !framed.is_empty() {
        assert!(framed.len() >= 2);
        let length = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        assert!(framed.len() >= length + 2);
        let message = WireMessage::parse_validated(&framed[2..length + 2]).unwrap();
        ids.push(message.id());
        framed = &framed[length + 2..];
    }
    ids
}

#[tokio::test(start_paused = true)]
async fn resolver_normalizes_cache_keys_and_requeries_after_expiry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = test_resolver(Arc::new(FakeIpManager::default()), Arc::clone(&calls), 2);

    resolver.query("EXAMPLE.com", 1).await.unwrap();
    resolver.query("example.COM.", 1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(3)).await;
    resolver.query("Example.com.", 1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn real_query_returns_real_addresses_and_shares_cache_with_fake_ip_query() {
    let calls = Arc::new(AtomicUsize::new(0));
    let fake_ips = Arc::new(FakeIpManager::default());
    let resolver = test_resolver(Arc::clone(&fake_ips), Arc::clone(&calls), 120);

    let real = resolver.query_real("Cache.Example", 1).await.unwrap();
    let real_address = a_answer(&real.wire);
    assert_eq!(real_address, Ipv4Addr::new(192, 0, 2, 44));
    assert!(fake_ips.get_domain(IpAddr::V4(real_address)).is_err());

    let fake = resolver.query("cache.example.", 1).await.unwrap();
    let fake_address = a_answer(&fake.wire);
    assert_ne!(fake_address, real_address);
    assert_eq!(
        fake_ips.get_domain(IpAddr::V4(fake_address)).unwrap(),
        "cache.example"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn ordinary_wire_query_restores_client_id_and_question() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = test_resolver(Arc::new(FakeIpManager::default()), Arc::clone(&calls), 120);
    let request = ordinary_request(0x4a31, "MiXeD.Example.");
    let original = WireMessage::parse_validated(&request).unwrap();
    let original_question = original.questions().next().unwrap().unwrap();

    let response = resolver.query_wire(&request).await.unwrap();
    let message = WireMessage::parse_validated(&response.wire).unwrap();
    let question = message.questions().next().unwrap().unwrap();
    assert_eq!(message.id(), 0x4a31);
    assert_eq!(
        question.name().to_string(),
        original_question.name().to_string()
    );
    assert_eq!(question.qtype(), original_question.qtype());
    assert_eq!(question.qclass(), original_question.qclass());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tsig_wire_query_uses_the_prebound_socket_and_preserves_request_bytes() {
    let resolver = DnsResolver::new(Arc::new(FakeIpManager::default()));
    let request = tsig_request(0x72a4, "signed.example.");
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let expected_request = request.clone();
    let upstream_task = tokio::spawn(async move {
        let mut buffer = [0_u8; u16::MAX as usize];
        let (length, client_address) = upstream.recv_from(&mut buffer).await.unwrap();
        let received = buffer[..length].to_vec();
        let mut response = received.clone();
        response[2] |= 0x80;
        upstream.send_to(&response, client_address).await.unwrap();
        (received, client_address)
    });
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bound_address = socket.local_addr().unwrap();

    let response = resolver
        .query_wire_with(
            &request,
            false,
            move |request_wire, deadline| {
                Box::pin(async move {
                    let wire = exchange_prebound_udp(
                        socket,
                        upstream_address,
                        &request_wire,
                        deadline,
                        false,
                    )
                    .await?;
                    Ok((upstream_address, wire))
                }) as QueryFuture
            },
            None,
            None,
        )
        .await
        .unwrap();
    let (received, client_address) = upstream_task.await.unwrap();

    assert_eq!(received, expected_request);
    assert_eq!(client_address, bound_address);
    let mut expected_response = expected_request;
    expected_response[2] |= 0x80;
    assert_eq!(response.wire, expected_response);
}

#[tokio::test(start_paused = true)]
async fn dns_tcp_session_handles_consecutive_frames_and_idle_timeout() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = test_resolver(Arc::new(FakeIpManager::default()), Arc::clone(&calls), 120);
    let first = tcp_frame(&ordinary_request(0x5204, "one.example."));
    let second = tcp_frame(&ordinary_request(0x5205, "two.example."));
    let session = session_for_frame(&first).await;
    let (mut client, mut server) = duplex(4096);
    client.write_all(&second).await.unwrap();
    client.shutdown().await.unwrap();

    let serve = tokio::spawn(async move { session.serve(&mut server, &resolver).await });
    let mut responses = Vec::new();
    client.read_to_end(&mut responses).await.unwrap();
    serve.await.unwrap().unwrap();

    assert_eq!(response_ids(&responses), [0x5204, 0x5205]);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let idle_calls = Arc::new(AtomicUsize::new(0));
    let idle_resolver = test_resolver(
        Arc::new(FakeIpManager::default()),
        Arc::clone(&idle_calls),
        120,
    );
    let idle_first = tcp_frame(&ordinary_request(0x5206, "idle.example."));
    let idle_session = session_for_frame(&idle_first).await;
    let (mut idle_client, mut idle_server) = duplex(4096);
    let idle_serve =
        tokio::spawn(async move { idle_session.serve(&mut idle_server, &idle_resolver).await });

    let mut prefix = [0; 2];
    idle_client.read_exact(&mut prefix).await.unwrap();
    let length = u16::from_be_bytes(prefix) as usize;
    let mut response = vec![0; length];
    idle_client.read_exact(&mut response).await.unwrap();
    assert_eq!(
        WireMessage::parse_validated(&response).unwrap().id(),
        0x5206
    );

    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    let error = idle_serve.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(idle_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn direct_udp_query_without_route_table_hits_upstream_once_and_uses_cache() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);

    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 4096];
        let (len, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        hits_clone.fetch_add(1, Ordering::SeqCst);
        let request = WireMessage::parse_validated(&buffer[..len]).unwrap();
        let question = request.questions().next().unwrap().unwrap();
        let mut builder = MessageBuilder::new_vec();
        builder.set_id(request.id());
        builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
        builder
            .push_question(question.name(), question.qtype(), question.qclass())
            .unwrap();
        builder
            .push_record(
                Section::Answer,
                question.name(),
                WireClass::IN,
                60,
                &A::new(Ipv4Addr::new(93, 184, 216, 34)),
            )
            .unwrap();
        let reply = builder.finish();
        upstream.send_to(&reply, peer).await.unwrap();
    });

    let resolver =
        DnsResolver::with_server_for_test(Arc::new(FakeIpManager::default()), upstream_addr);

    let first = resolver.query_real("direct.example", 1).await.unwrap();
    assert_eq!(a_answer(&first.wire), Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(first.source, DnsResponseSource::Upstream(upstream_addr));

    let second = resolver.query_real("direct.example.", 1).await.unwrap();
    assert_eq!(a_answer(&second.wire), Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(second.source, DnsResponseSource::Cache);

    server_task.await.unwrap();
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn active_route_table_resolver_shares_cache_across_generation_switches() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);

    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 4096];
        let (len, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        hits_clone.fetch_add(1, Ordering::SeqCst);
        let request = WireMessage::parse_validated(&buffer[..len]).unwrap();
        let question = request.questions().next().unwrap().unwrap();
        let mut builder = MessageBuilder::new_vec();
        builder.set_id(request.id());
        builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
        builder
            .push_question(question.name(), question.qtype(), question.qclass())
            .unwrap();
        builder
            .push_record(
                Section::Answer,
                question.name(),
                WireClass::IN,
                60,
                &A::new(Ipv4Addr::new(198, 51, 100, 10)),
            )
            .unwrap();
        let reply = builder.finish();
        upstream.send_to(&reply, peer).await.unwrap();
    });

    let active_routes = ActiveRouteTable::new();
    let cache = Arc::new(DnsCache::new());
    let resolver = DnsResolver::with_active_routes_and_server(
        Arc::new(FakeIpManager::default()),
        active_routes.clone(),
        cache,
        upstream_addr,
    );

    let first = resolver.query_real("dynamic.example", 1).await.unwrap();
    assert_eq!(a_answer(&first.wire), Ipv4Addr::new(198, 51, 100, 10));
    assert_eq!(first.source, DnsResponseSource::Upstream(upstream_addr));

    active_routes.set(None);
    let second = resolver.query_real("dynamic.example.", 1).await.unwrap();
    assert_eq!(a_answer(&second.wire), Ipv4Addr::new(198, 51, 100, 10));
    assert_eq!(second.source, DnsResponseSource::Cache);

    server_task.await.unwrap();
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn svcb_https_passes_through_with_edns0_for_real_and_direct_routes_and_blocks_proxy_with_nodata()
 {
    use crate::routing::{RoutingEngine, RoutingMode, RoutingPaths, TunExclusions};
    use dnsbox::rdata::Https;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let seen_edns = Arc::new(AtomicUsize::new(0));
    let seen_edns_clone = Arc::clone(&seen_edns);

    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 4096];
        for _ in 0..2 {
            let (len, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let request = WireMessage::parse_validated(&buffer[..len]).unwrap();
            if request
                .edns()
                .ok()
                .flatten()
                .is_some_and(|edns| edns.udp_payload_size() >= 1232)
            {
                seen_edns_clone.fetch_add(1, Ordering::SeqCst);
            }
            let question = request.questions().next().unwrap().unwrap();
            let mut builder = MessageBuilder::new_vec();
            builder.set_id(request.id());
            builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
            builder
                .push_question(question.name(), question.qtype(), question.qclass())
                .unwrap();
            let mut text_buf = [0_u8; 256];
            let https = Https::from_text("1 . alpn=\"h2,h3\"", &mut text_buf).unwrap();
            builder
                .push_record(Section::Answer, question.name(), WireClass::IN, 60, &https)
                .unwrap();
            let reply = builder.finish();
            upstream.send_to(&reply, peer).await.unwrap();
        }
    });

    let resolver =
        DnsResolver::with_server_for_test(Arc::new(FakeIpManager::default()), upstream_addr);

    let build_https_query = |id: u16, qname: &str| -> Vec<u8> {
        let mut builder = MessageBuilder::new_vec();
        builder.set_id(id);
        builder.set_flags(Flags::default().with_rd(true));
        builder
            .push_question(
                NameBuf::from_str(qname).unwrap(),
                Rtype::HTTPS,
                WireClass::IN,
            )
            .unwrap();
        builder.finish()
    };

    // 1. query_wire_real (fake_ip == false) 透传上游并返回真实 HTTPS 记录。
    let real_req = build_https_query(0x6101, "real-https.example.");
    let real_resp = resolver.query_wire_real(&real_req).await.unwrap();
    let real_msg = WireMessage::parse_validated(&real_resp.wire).unwrap();
    assert_eq!(real_msg.header().ancount, 1);

    // 2. fake_ip == true 结合 RoutingEngine：直连域名透传上游，代理/拒绝域名返回本地 NODATA。
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_dns_svcb_test_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::create_dir_all(dir.join("runtime")).unwrap();
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - DOMAIN,direct.example,DIRECT\n  - DOMAIN,proxy.example,ProxyGroup\n  - MATCH,REJECT\n",
    )
    .unwrap();
    let routing = RoutingEngine::new(paths, RoutingMode::Rule, TunExclusions::default(), None);

    let direct_req = build_https_query(0x6102, "Direct.Example.");
    let direct_resp = resolver
        .query_wire_with_routing(&direct_req, Some(&routing))
        .await
        .unwrap();
    let direct_msg = WireMessage::parse_validated(&direct_resp.wire).unwrap();
    assert_eq!(direct_msg.header().ancount, 1);

    let proxy_req = build_https_query(0x6103, "proxy.example.");
    let proxy_resp = resolver
        .query_wire_with_routing(&proxy_req, Some(&routing))
        .await
        .unwrap();
    let proxy_msg = WireMessage::parse_validated(&proxy_resp.wire).unwrap();
    assert_eq!(proxy_msg.header().ancount, 0);
    assert_eq!(proxy_resp.source, DnsResponseSource::Local);

    // 3. Direct 模式（含未显式列出的域名）同样透传，且无路由时 fake_ip=true 仍返回 NODATA。
    let no_routing_resp = resolver.query_wire(&direct_req).await.unwrap();
    assert_eq!(
        WireMessage::parse_validated(&no_routing_resp.wire)
            .unwrap()
            .header()
            .ancount,
        0
    );

    // 4. qr == 1 的非法响应报文必须在入口被拒绝。
    let mut bad_builder = MessageBuilder::new_vec();
    bad_builder.set_id(0x6104);
    bad_builder.set_flags(Flags::default().with_qr(true).with_rd(true));
    bad_builder
        .push_question(
            NameBuf::from_str("bad.example.").unwrap(),
            Rtype::HTTPS,
            WireClass::IN,
        )
        .unwrap();
    assert!(resolver.query_wire(&bad_builder.finish()).await.is_err());

    server_task.await.unwrap();
    assert_eq!(seen_edns.load(Ordering::SeqCst), 2);
    let _ = fs::remove_dir_all(&dir);
}
