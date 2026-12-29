use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use crate::routing::engine::test_support::{
    MapResolver, base_request, sample_dns_query, sample_quic_v1_initial, temp_data_dir,
};
use crate::routing::process_exclusion::{ExclusionRules, FlowProtocol};
use crate::routing::engine::resolve_track_policy;
use crate::routing::{
    DomainResolver, InboundKind, IpFamily, MatchSource, RouteAction, RouteRequest, RoutingEngine,
    RoutingMode, RoutingPaths, TrackPolicy, TunExclusions,
};

fn setup_exclusion_engine(tag: &str) -> (PathBuf, RoutingEngine, Arc<AtomicUsize>, PathBuf) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.rule_yaml, "rules:\n  - DOMAIN,direct.test,PROXY\n").unwrap();
    #[cfg(windows)]
    let self_clash = PathBuf::from(r"C:\Apps\clash.exe");
    #[cfg(not(windows))]
    let self_clash = PathBuf::from("/opt/apps/clash");
    let exclusion_rules = Arc::new(ExclusionRules::from_clash_and_self(&[], &self_clash).unwrap());
    let tun_exclusions =
        TunExclusions::new(exclusion_rules, vec!["192.168.0.0/16".parse().unwrap()]);
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let resolver: Arc<dyn DomainResolver> = Arc::new(MapResolver {
        calls: Arc::clone(&dns_calls),
        map: vec![(
            "lan.fake.test",
            Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]),
        )],
    });
    let engine = RoutingEngine::new(paths, RoutingMode::Global, tun_exclusions, Some(resolver));
    (dir, engine, dns_calls, self_clash)
}

#[tokio::test]
async fn enforces_tun_exclusions_above_modes() {
    let (dir, engine, dns_calls, self_clash) = setup_exclusion_engine("priority_tun");
    let clash_name = self_clash.file_name().unwrap().to_string_lossy().into_owned();
    let self_tun = engine
        .route(&RouteRequest {
            domain: Some("lan.fake.test".to_owned()),
            process_name: Some(clash_name),
            process_path: Some(self_clash.to_string_lossy().into_owned()),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(self_tun.source, MatchSource::TunProcessExclusion);
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);

    let lan_tun = engine
        .route(&RouteRequest {
            domain: Some("lan.fake.test".to_owned()),
            ip_family_hint: Some(IpFamily::V4),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(lan_tun.source, MatchSource::TunAddressExclusion);
    assert_eq!(lan_tun.rule_payload, "192.168.0.0/16");

    // Fake-IP 域名不传 ip_family_hint 时同样应命中 TUN 地址排除。
    let lan_tun_no_hint = engine
        .route(&RouteRequest {
            domain: Some("lan.fake.test".to_owned()),
            ip_family_hint: None,
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(lan_tun_no_hint.source, MatchSource::TunAddressExclusion);
    assert_eq!(lan_tun_no_hint.rule_payload, "192.168.0.0/16");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ignores_tun_exclusions_for_http_and_internal_and_respects_direct_mode() {
    let (dir, engine, _, self_clash) = setup_exclusion_engine("priority_http_internal");
    let clash_name = self_clash.file_name().unwrap().to_string_lossy().into_owned();
    let http_req = engine
        .route(&RouteRequest {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
            process_name: Some(clash_name),
            process_path: Some(self_clash.to_string_lossy().into_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(http_req.outbound, "GLOBAL");

    let internal_req = engine
        .route(&RouteRequest {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
            ..base_request(InboundKind::Internal)
        })
        .await;
    assert_eq!(internal_req.outbound, "GLOBAL");

    engine.set_mode(RoutingMode::Direct);
    let direct_req = engine
        .route(&RouteRequest {
            domain: Some("direct.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(direct_req.source, MatchSource::Mode);
    assert_eq!(direct_req.outbound, "DIRECT");
    let _ = fs::remove_dir_all(&dir);
}

fn setup_quic_policy_engine(tag: &str) -> (PathBuf, RoutingEngine, PathBuf) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    #[cfg(windows)]
    let self_clash = PathBuf::from(r"C:\Self\clash.exe");
    #[cfg(not(windows))]
    let self_clash = PathBuf::from("/opt/self/clash");
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - DOMAIN,proxy.example,ProxyNode\n  - DOMAIN,direct.example,DIRECT\n  - DOMAIN,reject.example,REJECT\n  - DOMAIN,drop.example,REJECT-DROP\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let exclusions = TunExclusions::new(
        Arc::new(ExclusionRules::from_clash_and_self(&[], &self_clash).unwrap()),
        vec!["192.168.0.0/16".parse().unwrap()],
    );
    let engine = RoutingEngine::new(paths, RoutingMode::Rule, exclusions, None);
    (dir, engine, self_clash)
}

#[tokio::test]
async fn blocks_proxy_udp_quic_while_allowing_dns_direct_and_tcp() {
    let (dir, engine, _) = setup_quic_policy_engine("quic_block_basic");
    assert!(engine.block_quic_proxy());
    let (quic, dns) = (sample_quic_v1_initial(), sample_dns_query());

    let blocked = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("proxy.example".to_owned()),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(blocked.source, MatchSource::QuicBlock);
    assert_eq!(blocked.track_policy, TrackPolicy::Untracked);

    let proxy_dns = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("proxy.example".to_owned()),
            dst_port: 53,
            udp_payload: Some(&dns),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(proxy_dns.outbound, "ProxyNode");
    assert_eq!(proxy_dns.track_policy, TrackPolicy::Tracked);

    let direct_quic = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("direct.example".to_owned()),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(direct_quic.action, RouteAction::Direct);
    assert_eq!(direct_quic.track_policy, TrackPolicy::Tracked);

    let tcp_req = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Tcp,
            domain: Some("proxy.example".to_owned()),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(tcp_req.outbound, "ProxyNode");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn quic_block_respects_exclusions_hot_toggle_and_reject_track_policy() {
    let (dir, engine, self_clash) = setup_quic_policy_engine("quic_block_toggle");
    let quic = sample_quic_v1_initial();
    engine.set_mode(RoutingMode::Global);

    let tun_addr = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(tun_addr.source, MatchSource::TunAddressExclusion);

    let tun_proc = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("proxy.example".to_owned()),
            process_name: Some(self_clash.file_name().unwrap().to_string_lossy().into_owned()),
            process_path: Some(self_clash.to_string_lossy().into_owned()),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(tun_proc.source, MatchSource::TunProcessExclusion);

    engine.set_block_quic_proxy(false);
    engine.set_mode(RoutingMode::Rule);
    let allowed = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("proxy.example".to_owned()),
            udp_payload: Some(&quic),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(allowed.outbound, "ProxyNode");

    for (domain, action) in [
        ("reject.example", RouteAction::Reject),
        ("drop.example", RouteAction::RejectDrop),
    ] {
        let dec = engine
            .route(&RouteRequest {
                domain: Some(domain.to_owned()),
                ..base_request(InboundKind::Http)
            })
            .await;
        assert_eq!(dec.action, action);
        assert_eq!(dec.track_policy, TrackPolicy::Untracked);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_track_policy_covers_all_sources_and_actions() {
    assert_eq!(
        resolve_track_policy(MatchSource::TunProcessExclusion, &RouteAction::Direct),
        TrackPolicy::Untracked
    );
    assert_eq!(
        resolve_track_policy(MatchSource::TunAddressExclusion, &RouteAction::Direct),
        TrackPolicy::Tracked
    );
    assert_eq!(
        resolve_track_policy(MatchSource::Rule, &RouteAction::Reject),
        TrackPolicy::Untracked
    );
    assert_eq!(
        resolve_track_policy(MatchSource::Rule, &RouteAction::RejectDrop),
        TrackPolicy::Untracked
    );
    assert_eq!(
        resolve_track_policy(MatchSource::QuicBlock, &RouteAction::Reject),
        TrackPolicy::Untracked
    );
    assert_eq!(
        resolve_track_policy(
            MatchSource::TempProbe,
            &RouteAction::Proxy("__vague_probe__".to_owned())
        ),
        TrackPolicy::Tracked
    );
}

fn setup_temp_probe_engine(tag: &str) -> (PathBuf, RoutingEngine) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.rule_yaml, "rules:\n  - DOMAIN,probe.test,DIRECT\n  - MATCH,DIRECT\n")
        .unwrap();
    let exclusion_rules = Arc::new(
        ExclusionRules::from_clash_and_self(
            &["excluded.exe".to_owned()],
            &PathBuf::from("/opt/apps/clash.exe"),
        )
        .unwrap(),
    );
    let exclusions = TunExclusions::new(exclusion_rules, vec!["10.10.0.0/16".parse().unwrap()]);
    let engine = RoutingEngine::new(paths, RoutingMode::Rule, exclusions, None);
    let temp_routes = engine.temp_probe_routes();
    temp_routes.set_probe_group(Some("__vague_probe__".to_owned()));
    temp_routes.insert(crate::probe::ProbeTarget::Domain("probe.test".to_owned()));
    temp_routes.insert(crate::probe::ProbeTarget::Ip("10.10.1.2".parse().unwrap()));
    (dir, engine)
}

#[tokio::test]
async fn temp_probe_routes_respect_exclusions_mode_and_inbound() {
    let (dir, engine) = setup_temp_probe_engine("temp_probe_prio");
    let excl_proc = engine
        .route(&RouteRequest {
            domain: Some("probe.test".to_owned()),
            process_name: Some("excluded.exe".to_owned()),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(excl_proc.source, MatchSource::TunProcessExclusion);

    for inbound in [InboundKind::Http, InboundKind::Tun] {
        let dec = engine
            .route(&RouteRequest {
                domain: Some("PROBE.TEST.".to_owned()),
                ..base_request(inbound)
            })
            .await;
        assert_eq!(dec.source, MatchSource::TempProbe);
        assert_eq!(dec.outbound, "__vague_probe__");
        assert_eq!(dec.rule_payload, "probe.test");
    }

    let internal_dec = engine
        .route(&RouteRequest {
            domain: Some("probe.test".to_owned()),
            ..base_request(InboundKind::Internal)
        })
        .await;
    assert_eq!(internal_dec.source, MatchSource::Rule);

    engine.set_mode(RoutingMode::Direct);
    let direct_dec = engine
        .route(&RouteRequest {
            domain: Some("probe.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(direct_dec.source, MatchSource::Mode);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn temp_probe_routes_follow_block_quic_proxy_policy() {
    let (dir, engine) = setup_temp_probe_engine("temp_probe_quic");
    let quic_payload = sample_quic_v1_initial();
    let blocked = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("probe.test".to_owned()),
            udp_payload: Some(&quic_payload),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(blocked.source, MatchSource::QuicBlock);
    assert_eq!(blocked.action, RouteAction::Reject);

    engine.set_block_quic_proxy(false);
    let proxied = engine
        .route(&RouteRequest {
            protocol: FlowProtocol::Udp,
            domain: Some("probe.test".to_owned()),
            udp_payload: Some(&quic_payload),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(proxied.source, MatchSource::TempProbe);
    assert_eq!(proxied.outbound, "__vague_probe__");
    let _ = fs::remove_dir_all(&dir);
}
