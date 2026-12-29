use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::bail;
use dnsbox::{
    Class as WireClass, Flags, Message as WireMessage, MessageBuilder, Name, NameBuf, Rtype,
    Section,
    edns::Opt,
    rdata::{A, RData, Tsig, TsigRcode},
};
use ipnet::IpNet;
use tokio::{net::UdpSocket, time::Instant};
use vague_rule::proxy_config::DnsConfig;

use super::*;
use crate::dns::upstream::QueryFuture;
use crate::{
    dns::{
        FakeIpManager,
        cache::{CacheKey, DnsCache},
        upstream::{
            build_query_wire, ensure_request_opt, exchange_prebound_udp, has_opt_record, race_group,
        },
    },
    routing::{
        geodata::{GeoDataStore, GeoSiteQuery},
        matcher::{GeoIpMatcher, IpRangeSetBuilder},
    },
};

fn build_a_reply(id: u16, qname: &str, ip: Ipv4Addr, with_opt: bool) -> Vec<u8> {
    let owner = NameBuf::from_str(qname).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
    builder
        .push_question(&owner, Rtype::A, WireClass::IN)
        .unwrap();
    builder
        .push_record(Section::Answer, &owner, WireClass::IN, 60, &A::new(ip))
        .unwrap();
    if with_opt {
        builder
            .push_additional(Name::ROOT, WireClass::new(1232), 0, &Opt::EMPTY)
            .unwrap();
    }
    builder.finish()
}

fn build_empty_reply(id: u16, qname: &str) -> Vec<u8> {
    let owner = NameBuf::from_str(qname).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
    builder
        .push_question(&owner, Rtype::A, WireClass::IN)
        .unwrap();
    builder.finish()
}

fn make_cn_matcher(cidrs: &[&str]) -> GeoIpMatcher {
    let mut builder = IpRangeSetBuilder::new();
    for cidr in cidrs {
        builder.insert_net(cidr.parse::<IpNet>().unwrap());
    }
    GeoIpMatcher::new(builder.finish(), false, cidrs.len())
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        buf.push(if value == 0 { byte } else { byte | 0x80 });
        if value == 0 {
            break;
        }
    }
}

fn push_bytes(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
    push_varint(buf, (u64::from(field) << 3) | 2);
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn encode_geoip_cn(octets: [u8; 4], prefix: u64) -> Vec<u8> {
    let (mut cidr, mut entry, mut list) = (Vec::new(), Vec::new(), Vec::new());
    push_bytes(&mut cidr, 1, &octets);
    push_varint(&mut cidr, 2 << 3);
    push_varint(&mut cidr, prefix);
    push_bytes(&mut entry, 1, b"CN");
    push_bytes(&mut entry, 2, &cidr);
    push_bytes(&mut list, 1, &entry);
    list
}

fn encode_geosite(code: &str, domain: &str) -> Vec<u8> {
    let (mut dom, mut entry, mut list) = (Vec::new(), Vec::new(), Vec::new());
    push_varint(&mut dom, 1 << 3);
    push_varint(&mut dom, 2);
    push_bytes(&mut dom, 2, domain.as_bytes());
    push_bytes(&mut entry, 1, code.as_bytes());
    push_bytes(&mut entry, 2, &dom);
    push_bytes(&mut list, 1, &entry);
    list
}

#[test]
fn polluted_domains_take_priority_over_direct_domains() {
    let config = DnsConfig {
        default_dns: vec!["119.29.29.29".to_owned()],
        polluted_dns: vec!["1.1.1.1".to_owned()],
        clash_ech_dns: vec!["tls://dot.pub".to_owned()],
        direct_domains: vec!["DOMAIN-SUFFIX,example.com".to_owned()],
        polluted_domains: vec!["DOMAIN,blocked.example.com".to_owned()],
        outbound_priority: vague_rule::OutboundPriority::PreferIpv4,
    };
    let state = DnsSplitState::from_config(&config, Path::new(""), Path::new("")).unwrap();
    assert_eq!(
        state.select_group("blocked.example.com.", 1),
        DnsGroup::Polluted
    );
    assert_eq!(state.select_group("ok.example.com.", 1), DnsGroup::Default);
    assert_eq!(state.select_group("other.org.", 1), DnsGroup::Race);
    assert_eq!(state.select_group("other.org.", 16), DnsGroup::Default);
    assert_eq!(
        state.select_group("blocked.example.com.", 16),
        DnsGroup::Polluted
    );
}

#[tokio::test]
async fn race_group_returns_first_ok_and_errors_when_empty() {
    assert!(
        race_group(&[], |_| Box::pin(async { bail!("unused") }))
            .await
            .is_err()
    );

    let slow: SocketAddr = "127.0.0.1:10053".parse().unwrap();
    let fast: SocketAddr = "127.0.0.1:10054".parse().unwrap();
    let (winner, body) = race_group(&[slow, fast], move |server| {
        Box::pin(async move {
            if server == slow {
                std::future::pending::<()>().await;
                Ok((server, vec![1]))
            } else {
                Ok((server, vec![2]))
            }
        })
    })
    .await
    .unwrap();
    assert_eq!(winner, fast);
    assert_eq!(body, vec![2]);
}

#[tokio::test]
async fn exchange_prebound_udp_discards_spoofed_reply_without_opt_and_accepts_opt_reply() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let req = build_query_wire("polluted.example.", 1, true).unwrap();
    assert!(has_opt_record(&req).unwrap());

    let req_clone = req.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let (len, peer) = server.recv_from(&mut buf).await.unwrap();
        let incoming = WireMessage::parse_validated(&buf[..len]).unwrap();
        let id = incoming.id();
        // 先从独立端口发送来源不符的伪造响应（含 OPT）。
        let wrong_src = build_a_reply(id, "polluted.example.", Ipv4Addr::new(9, 9, 9, 9), true);
        other_source.send_to(&wrong_src, peer).await.unwrap();
        // 再从目标上游发送无 OPT 抢答包。
        let spoof_no_opt = build_a_reply(id, "polluted.example.", Ipv4Addr::new(6, 6, 6, 6), false);
        server.send_to(&spoof_no_opt, peer).await.unwrap();
        // 最后发送携带 OPT 的合法响应。
        let valid_opt = build_a_reply(id, "polluted.example.", Ipv4Addr::new(1, 1, 1, 1), true);
        server.send_to(&valid_opt, peer).await.unwrap();
        assert_eq!(buf[..len], req_clone[..]);
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    let reply = exchange_prebound_udp(client_std, server_addr, &req, deadline, true)
        .await
        .unwrap();
    task.await.unwrap();

    let msg = WireMessage::parse_validated(&reply).unwrap();
    let ans = msg.answers().next().unwrap().unwrap();
    assert!(matches!(ans.data().unwrap(), RData::A(a) if a.addr == Ipv4Addr::new(1, 1, 1, 1)));
}

#[test]
fn ensure_request_opt_appends_opt_except_when_tsig_present() {
    let mut plain = MessageBuilder::new_vec();
    plain.set_id(0x1111);
    plain.set_flags(Flags::default().with_rd(true));
    plain
        .push_question(
            NameBuf::from_str("example.com.").unwrap(),
            Rtype::TXT,
            WireClass::IN,
        )
        .unwrap();
    let plain_wire = plain.finish();
    assert!(!has_opt_record(&plain_wire).unwrap());
    let (with_opt, has_opt) = ensure_request_opt(&plain_wire).unwrap();
    assert!(has_opt);
    assert!(has_opt_record(&with_opt).unwrap());

    let mut tsig_builder = MessageBuilder::new_vec();
    tsig_builder.set_id(0x2222);
    tsig_builder.set_flags(Flags::default().with_rd(true));
    tsig_builder
        .push_question(
            NameBuf::from_str("signed.example.").unwrap(),
            Rtype::TXT,
            WireClass::IN,
        )
        .unwrap();
    let tsig = Tsig {
        algorithm: Name::ROOT,
        time_signed: 0,
        fudge: 0,
        mac: &[],
        original_id: 0x2222,
        error: TsigRcode::NOERROR,
        other: &[],
    };
    tsig_builder
        .push_record(
            Section::Additional,
            NameBuf::from_str("key.example.").unwrap(),
            WireClass::ANY,
            0,
            &tsig,
        )
        .unwrap();
    let tsig_wire = tsig_builder.finish();
    let (preserved, preserved_has_opt) = ensure_request_opt(&tsig_wire).unwrap();
    assert!(!preserved_has_opt);
    assert_eq!(preserved, tsig_wire);
    assert!(!has_opt_record(&preserved).unwrap());
}

fn build_multi_a_reply(id: u16, qname: &str, ips: &[Ipv4Addr], with_opt: bool) -> Vec<u8> {
    let owner = NameBuf::from_str(qname).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
    builder
        .push_question(&owner, Rtype::A, WireClass::IN)
        .unwrap();
    for &ip in ips {
        builder
            .push_record(Section::Answer, &owner, WireClass::IN, 60, &A::new(ip))
            .unwrap();
    }
    if with_opt {
        builder
            .push_additional(Name::ROOT, WireClass::new(1232), 0, &Opt::EMPTY)
            .unwrap();
    }
    builder.finish()
}

#[test]
fn choose_race_winner_covers_cn_geoip_matrix_and_missing_fallback() {
    let cn = make_cn_matcher(&["223.5.5.0/24"]);
    let d_addr: SocketAddr = "119.29.29.29:53".parse().unwrap();
    let p_addr: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let cn_wire = build_a_reply(1, "a.example.", Ipv4Addr::new(223, 5, 5, 5), false);
    let foreign_wire = build_a_reply(1, "a.example.", Ipv4Addr::new(8, 8, 8, 8), true);
    let mixed_d_wire = build_multi_a_reply(
        1,
        "a.example.",
        &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(223, 5, 5, 5)],
        false,
    );
    let mixed_p_wire = build_multi_a_reply(
        1,
        "a.example.",
        &[Ipv4Addr::new(223, 5, 5, 5), Ipv4Addr::new(8, 8, 8, 8)],
        true,
    );
    let empty_wire = build_empty_reply(1, "a.example.");

    // 默认命中国内 -> 取默认
    let w = choose_race_winner(
        Ok((d_addr, cn_wire.clone())),
        Ok((p_addr, foreign_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, d_addr);

    // 默认与防污染均命中国内 -> 取默认
    let w = choose_race_winner(
        Ok((d_addr, cn_wire.clone())),
        Ok((p_addr, cn_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, d_addr);

    // 默认非国内、防污染命中国内 -> 取默认
    let w = choose_race_winner(
        Ok((d_addr, foreign_wire.clone())),
        Ok((p_addr, cn_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, d_addr);

    // 两者均非国内 -> 取防污染
    let w = choose_race_winner(
        Ok((d_addr, foreign_wire.clone())),
        Ok((p_addr, foreign_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, p_addr);

    // 默认混合(CN+非CN) -> 过滤掉非CN后仍有CN -> 取默认
    let w = choose_race_winner(
        Ok((d_addr, mixed_d_wire)),
        Ok((p_addr, foreign_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, d_addr);

    // 默认非CN、防污染混合(CN+非CN) -> 防污染过滤掉CN后仍有非CN -> 取防污染
    let w = choose_race_winner(
        Ok((d_addr, foreign_wire.clone())),
        Ok((p_addr, mixed_p_wire)),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, p_addr);

    // 仅默认无回答 -> 取防污染
    let w = choose_race_winner(
        Ok((d_addr, empty_wire.clone())),
        Ok((p_addr, foreign_wire.clone())),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, p_addr);

    // 仅防污染无回答 -> 取默认
    let w = choose_race_winner(
        Ok((d_addr, foreign_wire.clone())),
        Ok((p_addr, empty_wire)),
        Some(&cn),
    )
    .unwrap();
    assert_eq!(w.0, d_addr);

    // 单方失败 -> 取成功方
    let w = choose_race_winner(Err(anyhow::anyhow!("timeout")), Ok((p_addr, cn_wire.clone())), Some(&cn)).unwrap();
    assert_eq!(w.0, p_addr);
    let w = choose_race_winner(Ok((d_addr, cn_wire.clone())), Err(anyhow::anyhow!("timeout")), Some(&cn)).unwrap();
    assert_eq!(w.0, d_addr);
    assert!(choose_race_winner(Err(anyhow::anyhow!("d")), Err(anyhow::anyhow!("p")), Some(&cn)).is_err());

    // 缺少 geoip.dat / cn_geoip -> 降级取默认
    let w = choose_race_winner(Ok((d_addr, foreign_wire)), Ok((p_addr, cn_wire)), None).unwrap();
    assert_eq!(w.0, d_addr);
}

#[test]
fn cache_clear_increments_epoch_and_blocks_stale_insert() {
    let cache = DnsCache::new();
    let now = Instant::now();
    let key = CacheKey {
        qname: "example.com.".to_owned(),
        qtype: 1,
    };
    let old_epoch = cache.epoch();
    cache.insert(key.clone(), vec![1], now, Duration::from_secs(60));
    assert!(cache.get(&key, now).is_some());

    cache.clear();
    assert_ne!(cache.epoch(), old_epoch);
    assert!(cache.get(&key, now).is_none());
    assert!(!cache.insert_if_epoch(old_epoch, key.clone(), vec![2], now, Duration::from_secs(60)));
    assert!(cache.get(&key, now).is_none());
    assert!(cache.insert_if_epoch(cache.epoch(), key.clone(), vec![3], now, Duration::from_secs(60)));
    assert_eq!(cache.get(&key, now).unwrap().0, vec![3]);
}

#[test]
fn dns_split_state_reuses_shared_geodata_store_without_disk_reads() {
    let dir = std::env::temp_dir().join(format!("vague_dns_shared_geo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let geosite_path = dir.join("geosite.dat");
    let geoip_path = dir.join("geoip.dat");
    fs::write(&geosite_path, encode_geosite("CN", "cn-site.example")).unwrap();
    fs::write(&geoip_path, encode_geoip_cn([223, 5, 5, 0], 24)).unwrap();

    let mut shared_store = GeoDataStore::new(geosite_path.clone(), geoip_path.clone());
    let cn_query = GeoSiteQuery {
        code: "cn".to_owned(),
        attrs: Vec::new(),
    };
    shared_store.ensure_geosites(std::slice::from_ref(&cn_query));
    shared_store.ensure_geoips(&["cn".to_owned()]);

    // 删除磁盘文件后，from_config_with_geodata 仍可完全复用共享缓存。
    fs::remove_file(&geosite_path).unwrap();
    fs::remove_file(&geoip_path).unwrap();

    let config = DnsConfig {
        default_dns: vec!["119.29.29.29".to_owned()],
        polluted_dns: vec!["1.1.1.1".to_owned()],
        clash_ech_dns: vec!["tls://dot.pub".to_owned()],
        direct_domains: vec!["GEOSITE,cn".to_owned()],
        polluted_domains: Vec::new(),
        outbound_priority: vague_rule::OutboundPriority::PreferIpv4,
    };
    let state = DnsSplitState::from_config_with_geodata(&config, &shared_store).unwrap();
    assert_eq!(state.select_group("sub.cn-site.example.", 1), DnsGroup::Default);
    assert!(
        state
            .cn_geoip
            .as_ref()
            .unwrap()
            .matches(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn replace_split_state_clears_resolver_cache_and_prevents_stale_backfill() {
    let fake_ips = Arc::new(FakeIpManager::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let calls_clone = Arc::clone(&calls);
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    let resolver = Arc::new(crate::dns::query::tests::resolver_with_backend(
        fake_ips,
        move |qname, _| {
            let calls = Arc::clone(&calls_clone);
            let entered = Arc::clone(&entered_clone);
            let release = Arc::clone(&release_clone);
            Box::pin(async move {
                let seq = calls.fetch_add(1, Ordering::SeqCst) + 1;
                if seq == 1 {
                    entered.notify_one();
                    release.notified().await;
                    Ok((
                        "119.29.29.29:53".parse().unwrap(),
                        build_a_reply(1, &qname, Ipv4Addr::new(192, 0, 2, 1), false),
                    ))
                } else {
                    Ok((
                        "223.5.5.5:53".parse().unwrap(),
                        build_a_reply(2, &qname, Ipv4Addr::new(192, 0, 2, 2), false),
                    ))
                }
            })
        },
    ));

    // 启动在途旧查询并在其读取旧 epoch 后触发重载，验证旧响应无法回填新缓存。
    let inflight_resolver = Arc::clone(&resolver);
    let inflight = tokio::spawn(async move {
        inflight_resolver.query_real("race.example", 1).await.unwrap()
    });
    entered.notified().await;
    resolver.replace_split_state(DnsSplitState::single_server(
        "223.5.5.5:53".parse().unwrap(),
    ));
    release.notify_one();

    let stale_resp = inflight.await.unwrap();
    assert_eq!(extract_answer_ips(&stale_resp.wire).unwrap(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);

    let fresh_resp = resolver.query_real("race.example", 1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(extract_answer_ips(&fresh_resp.wire).unwrap(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
}

#[tokio::test]
async fn polluted_tsig_non_a_query_skips_opt_and_accepts_reply_without_opt() {
    let polluted_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let polluted_addr = polluted_server.local_addr().unwrap();

    let mut tsig_builder = MessageBuilder::new_vec();
    tsig_builder.set_id(0x3344);
    tsig_builder.set_flags(Flags::default().with_rd(true));
    tsig_builder
        .push_question(
            NameBuf::from_str("signed.polluted.example.").unwrap(),
            Rtype::TXT,
            WireClass::IN,
        )
        .unwrap();
    let tsig = Tsig {
        algorithm: Name::ROOT,
        time_signed: 0,
        fudge: 0,
        mac: &[],
        original_id: 0x3344,
        error: TsigRcode::NOERROR,
        other: &[],
    };
    tsig_builder
        .push_record(
            Section::Additional,
            NameBuf::from_str("key.example.").unwrap(),
            WireClass::ANY,
            0,
            &tsig,
        )
        .unwrap();
    let req_wire = tsig_builder.finish();
    let expected_req = req_wire.clone();

    let server_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let (len, peer) = polluted_server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], expected_req.as_slice());
        assert!(!has_opt_record(&buf[..len]).unwrap());
        let mut reply = buf[..len].to_vec();
        reply[2] |= 0x80;
        polluted_server.send_to(&reply, peer).await.unwrap();
    });

    let resolver = crate::dns::DnsResolver::new(Arc::new(FakeIpManager::default()));
    let cfg = DnsConfig {
        default_dns: vec!["127.0.0.1:9".to_owned()],
        polluted_dns: vec![polluted_addr.to_string()],
        clash_ech_dns: vec!["tls://dot.pub".to_owned()],
        direct_domains: Vec::new(),
        polluted_domains: vec!["DOMAIN-SUFFIX,polluted.example".to_owned()],
        outbound_priority: vague_rule::OutboundPriority::PreferIpv4,
    };
    resolver.replace_split_state(
        DnsSplitState::from_config(&cfg, Path::new(""), Path::new("")).unwrap(),
    );

    let resp = resolver.query_wire_real(&req_wire).await.unwrap();
    server_task.await.unwrap();
    assert!(!has_opt_record(&resp.wire).unwrap());
    let mut expected_reply = req_wire;
    expected_reply[2] |= 0x80;
    assert_eq!(resp.wire, expected_reply);
}

#[tokio::test]
async fn upstream_ipv6_servers_skipped_without_outbound_and_race_falls_back() {
    struct EchoBackend;
    impl DnsBackend for EchoBackend {
        fn query(&self, _qname: String, _qtype: u16, _deadline: Instant) -> QueryFuture {
            Box::pin(async { bail!("unused") })
        }

        fn query_server(
            &self,
            server: SocketAddr,
            qname: String,
            _qtype: u16,
            _wants_edns: bool,
            _deadline: Instant,
        ) -> QueryFuture {
            Box::pin(async move {
                Ok((
                    server,
                    build_a_reply(1, &qname, Ipv4Addr::new(93, 184, 216, 34), false),
                ))
            })
        }
    }

    let backend: Arc<dyn DnsBackend> = Arc::new(EchoBackend);
    let v6_only_cfg = DnsConfig {
        default_dns: vec!["[2402:4e00::]".to_owned()],
        polluted_dns: vec!["1.1.1.1".to_owned()],
        clash_ech_dns: vec!["tls://dot.pub".to_owned()],
        direct_domains: vec!["DOMAIN,direct.example".to_owned()],
        polluted_domains: Vec::new(),
        outbound_priority: vague_rule::OutboundPriority::PreferIpv4,
    };
    let split = DnsSplitState::from_config(&v6_only_cfg, Path::new(""), Path::new("")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);

    // Default 组全是 IPv6 且无 IPv6 出站 -> 报错。
    assert!(
        execute_split_query(&backend, &split, "direct.example.", 1, deadline, false)
            .await
            .is_err()
    );
    // Race 组中 Default 组空 -> 自动回退 Polluted 组成功。
    let (winner, _) =
        execute_split_query(&backend, &split, "race.example.", 1, deadline, false)
            .await
            .unwrap();
    assert_eq!(winner, "1.1.1.1:53".parse::<SocketAddr>().unwrap());
    // 有 IPv6 出站 -> 正常使用 IPv6 上游。
    let (winner_v6, _) =
        execute_split_query(&backend, &split, "direct.example.", 1, deadline, true)
            .await
            .unwrap();
    assert_eq!(winner_v6, "[2402:4e00::]:53".parse::<SocketAddr>().unwrap());
}
