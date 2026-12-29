use super::*;
use crate::SsProxyConfig;
use crate::dns::{DnsResolver, FakeIpManager, cache::DnsCache, fake_ip::RecordType};
use crate::routing::process_exclusion::ExclusionRules;
use crate::routing::process_lookup::{ProcessLookupBackend, ProcessLookupCoordinator};
use crate::routing::{
    ActiveRouteTable, DomainResolver, MatchSource, ResolveFuture, RouteAction, RoutingEngine,
    RoutingMode, RoutingPaths, TunExclusions,
};
use crate::tracker::ConnectionTracker;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_data_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vague_tun_inbound_{prefix}_{ts}_{seq}"));
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::create_dir_all(dir.join("geodata")).unwrap();
    dir
}

struct StubResolver(IpAddr);

impl DomainResolver for StubResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let ip = self.0;
        Box::pin(async move { Ok(vec![ip]) })
    }
}

struct StubProcessBackend {
    responses: HashMap<SocketQuery, ProcessIdentity>,
}

impl ProcessLookupBackend for StubProcessBackend {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>> {
        Ok(queries
            .iter()
            .map(|query| self.responses.get(query).cloned())
            .collect())
    }
}

fn build_test_pipeline(
    dir: &std::path::Path,
    rule_yaml: &str,
    exclusions: TunExclusions,
    resolver: Arc<dyn DomainResolver>,
    responses: HashMap<SocketQuery, ProcessIdentity>,
) -> CorePipeline {
    let paths = RoutingPaths::from_data_dir(dir);
    fs::write(&paths.rule_yaml, rule_yaml).unwrap();
    let active_routes = ActiveRouteTable::new();
    let fake_ips = Arc::new(FakeIpManager::default());
    let dns = Arc::new(DnsResolver::with_active_route_table(
        Arc::clone(&fake_ips),
        active_routes.clone(),
        Arc::new(DnsCache::new()),
    ));
    let routing = RoutingEngine::new(
        paths,
        RoutingMode::Rule,
        exclusions,
        Some(Arc::clone(&resolver)),
    );
    let process_lookup =
        ProcessLookupCoordinator::with_backend(Arc::new(StubProcessBackend { responses }));
    CorePipeline::with_components(
        routing,
        active_routes,
        fake_ips,
        dns,
        resolver,
        process_lookup,
        Arc::new(ConnectionTracker::new()),
    )
}

#[tokio::test]
async fn fake_ip_lookup_missing_or_family_mismatch_is_rejected() {
    let dir = temp_data_dir("fake_missing");
    let pipeline = build_test_pipeline(
        &dir,
        "rules:\n  - MATCH,DIRECT\n",
        TunExclusions::default(),
        Arc::new(StubResolver(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))),
        HashMap::new(),
    );

    let fake_miss = FlowEndpoints::from_tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 50000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 99)), 443),
    );
    let err = resolve_tun_flow(&pipeline, fake_miss).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);

    let family_mismatch = FlowEndpoints::from_tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50000),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 5)), 443),
    );
    let err = resolve_tun_flow(&pipeline, family_mismatch)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distinguishes_tun_exclusion_from_ordinary_direct_preserves_domain_and_full_process_path() {
    let dir = temp_data_dir("full_path");
    let rules = Arc::new(ExclusionRules::from_items(
        &["excluded.exe".to_owned()],
        &[],
    ));
    let exclusions = TunExclusions::new(rules, vec!["192.0.2.0/24".parse().unwrap()]);

    let src_excluded: SocketAddr = "198.18.0.1:41001".parse().unwrap();
    let dst_excluded: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let src_addr_excluded: SocketAddr = "198.18.0.1:41004".parse().unwrap();
    let dst_addr_excluded: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let src_direct: SocketAddr = "198.18.0.1:41002".parse().unwrap();
    let dst_direct_real: SocketAddr = "203.0.113.10:80".parse().unwrap();
    let src_proxy: SocketAddr = "198.18.0.1:41003".parse().unwrap();

    let mut responses = HashMap::new();
    responses.insert(
        SocketQuery::tcp(src_excluded, dst_excluded),
        ProcessIdentity {
            pid: 100,
            name: "excluded.exe".to_owned(),
            path: Some("C:\\Program Files\\excluded.exe".to_owned()),
        },
    );
    responses.insert(
        SocketQuery::tcp(src_direct, dst_direct_real),
        ProcessIdentity {
            pid: 200,
            name: "browser.exe".to_owned(),
            path: Some("C:\\Program Files\\browser.exe".to_owned()),
        },
    );

    let pipeline = build_test_pipeline(
        &dir,
        "rules:\n  - PROCESS-NAME,browser.exe,DIRECT\n  - DOMAIN,secret.example,GroupA\n  - MATCH,REJECT\n",
        exclusions,
        Arc::new(StubResolver(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))),
        responses,
    );
    pipeline
        .update_ss_proxy(SsProxyConfig::with_user_psks(
            "127.0.0.1:8388".parse().unwrap(),
            "EREREREREREREREREREREQ==",
            [(
                "GroupA".to_owned(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            )],
        ))
        .unwrap();

    // 1. 命中 TUN 进程排除：标记 is_excluded_dns() == true 且 track_policy == Untracked。
    let excl_flow = resolve_tun_flow(
        &pipeline,
        FlowEndpoints::from_tcp(src_excluded, dst_excluded),
    )
    .await
    .unwrap();
    assert!(excl_flow.is_excluded_dns());
    assert_eq!(
        excl_flow.decision.track_policy,
        crate::routing::TrackPolicy::Untracked
    );
    assert_eq!(excl_flow.action(), &RouteAction::Direct);

    // 1b. 命中 TUN 地址排除：标记 is_excluded_dns() == true，但保留连接追踪（TrackPolicy::Tracked）。
    let addr_excl_flow = resolve_tun_flow(
        &pipeline,
        FlowEndpoints::from_tcp(src_addr_excluded, dst_addr_excluded),
    )
    .await
    .unwrap();
    assert!(addr_excl_flow.is_excluded_dns());
    assert_eq!(
        addr_excl_flow.decision.track_policy,
        crate::routing::TrackPolicy::Tracked
    );
    assert_eq!(
        addr_excl_flow.decision.source,
        MatchSource::TunAddressExclusion
    );
    assert_eq!(addr_excl_flow.action(), &RouteAction::Direct);

    // 2. 普通规则 DIRECT（无 PROCESS-PATH 规则时仍保留完整 process_path）：不标记 is_excluded_dns()。
    let direct_flow = resolve_tun_flow(
        &pipeline,
        FlowEndpoints::from_tcp(src_direct, dst_direct_real),
    )
    .await
    .unwrap();
    assert!(!direct_flow.is_excluded_dns());
    assert_eq!(
        direct_flow.decision.track_policy,
        crate::routing::TrackPolicy::Tracked
    );
    assert_eq!(direct_flow.decision.source, MatchSource::Rule);
    assert_eq!(direct_flow.action(), &RouteAction::Direct);
    assert_eq!(
        direct_flow.process.as_ref().map(|p| p.name.as_str()),
        Some("browser.exe")
    );
    assert_eq!(
        direct_flow.process.as_ref().and_then(|p| p.path.as_deref()),
        Some("C:\\Program Files\\browser.exe")
    );

    // 3. Fake-IP 域名反查保留原始域名送入 GroupA。
    let fake_ip = pipeline
        .fake_ips()
        .get_ip("secret.example", RecordType::A)
        .unwrap();
    let proxy_flow = resolve_tun_flow(
        &pipeline,
        FlowEndpoints::from_tcp(src_proxy, SocketAddr::new(fake_ip, 443)),
    )
    .await
    .unwrap();
    assert_eq!(
        proxy_flow.action(),
        &RouteAction::Proxy("GroupA".to_owned())
    );
    assert_eq!(
        proxy_flow.target,
        OutboundTarget::Domain {
            host: "secret.example".to_owned(),
            port: 443,
        }
    );
    assert_eq!(proxy_flow.ip_family_hint(), None);
    assert_eq!(direct_flow.ip_family_hint(), Some(IpFamily::V4));

    let fake_v6 = pipeline
        .fake_ips()
        .get_ip("secret-v6.example", RecordType::Aaaa)
        .unwrap();
    let v6_flow = resolve_tun_flow(
        &pipeline,
        FlowEndpoints::from_tcp(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1)), 50001),
            SocketAddr::new(fake_v6, 443),
        ),
    )
    .await
    .unwrap();
    assert_eq!(v6_flow.ip_family_hint(), None);

    // 验证 Fake-IPv6 域名在 RouteRequest 层同样传 ip_family_hint == None，可命中 IPv4 IP-CIDR 规则。
    let cidr_dir = temp_data_dir("fake_v6_cidr");
    let cidr_pipeline = build_test_pipeline(
        &cidr_dir,
        "rules:\n  - IP-CIDR,93.184.216.0/24,GroupA\n  - MATCH,REJECT\n",
        TunExclusions::default(),
        Arc::new(StubResolver(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))),
        HashMap::new(),
    );
    let cidr_fake_v6 = cidr_pipeline
        .fake_ips()
        .get_ip("v4-cidr.example", RecordType::Aaaa)
        .unwrap();
    let cidr_flow = resolve_tun_flow(
        &cidr_pipeline,
        FlowEndpoints::from_tcp(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1)), 50002),
            SocketAddr::new(cidr_fake_v6, 443),
        ),
    )
    .await
    .unwrap();
    assert_eq!(cidr_flow.action(), &RouteAction::Proxy("GroupA".to_owned()));
    cidr_pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&cidr_dir);

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
