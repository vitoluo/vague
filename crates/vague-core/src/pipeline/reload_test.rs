use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use super::super::CorePipeline;
use super::super::test_support::{
    FailingDomainResolver, build_test_pipeline, register_tracked_conn, temp_data_dir,
};
use crate::routing::process_lookup::ProcessLookupCoordinator;
use crate::routing::{ReloadTarget, RoutingMode, RoutingPaths};
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

fn write_reload_test_rules(paths: &RoutingPaths, ip_outbound: &str, reject_action: &str) {
    fs::write(
        &paths.rule_yaml,
        format!(
            "rule-providers:\n  DynSet:\n    type: file\n    behavior: domain\n    format: text\n    path: dyn.list\nrules:\n  - IP-CIDR,203.0.113.0/24,ProxyCidr,no-resolve\n  - RULE-SET,DynSet,ProxyA\n  - DOMAIN,to-reject.example,{reject_action}\n  - IP-CIDR,198.51.100.0/24,{ip_outbound}\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
}

fn setup_reload_pipeline(dir: &Path) -> (CorePipeline, Arc<ConnectionTracker>, RoutingPaths) {
    let paths = RoutingPaths::from_data_dir(dir);
    fs::write(paths.ruleset_dir.join("dyn.list"), b"unchanged.example\n").unwrap();
    write_reload_test_rules(&paths, "DIRECT", "DIRECT");
    let (pipeline, tracker) = build_test_pipeline(
        dir,
        Arc::new(FailingDomainResolver),
        ProcessLookupCoordinator::new(),
    );
    (pipeline, tracker, paths)
}

#[tokio::test]
async fn reload_routing_skips_rematch_when_empty_or_non_rule_mode() {
    let dir = temp_data_dir("reload_modes");
    let (pipeline, tracker, paths) = setup_reload_pipeline(&dir);
    let changed = register_tracked_conn(
        &tracker,
        "switched.example",
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        "DIRECT",
    );

    assert!(!pipeline.reload_routing(ReloadTarget::RuleSet(Vec::new())).await.unwrap());
    assert!(!changed.is_cancelled());

    fs::write(paths.ruleset_dir.join("dyn.list"), b"unchanged.example\nswitched.example\n").unwrap();
    for mode in [RoutingMode::Global, RoutingMode::Direct] {
        pipeline.routing().set_mode(mode);
        assert!(
            pipeline
                .reload_routing(ReloadTarget::RuleSet(vec!["DynSet".to_owned()]))
                .await
                .unwrap()
        );
        assert!(!changed.is_cancelled());
    }

    drop(changed);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_routing_closes_only_outbound_changed_connections_in_rule_mode() {
    let dir = temp_data_dir("reload_rematch");
    let (pipeline, tracker, paths) = setup_reload_pipeline(&dir);

    let domain_changed = register_tracked_conn(&tracker, "switched.example", Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))), "DIRECT");
    let domain_safe = register_tracked_conn(&tracker, "stay-direct.example", Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))), "DIRECT");
    let domain_same = register_tracked_conn(&tracker, "unchanged.example", None, "ProxyA");
    let ip_changed = register_tracked_conn(&tracker, "198.51.100.8", Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8))), "DIRECT");
    let to_reject = register_tracked_conn(&tracker, "to-reject.example", None, "DIRECT");

    fs::write(paths.ruleset_dir.join("dyn.list"), b"unchanged.example\nswitched.example\n").unwrap();
    assert!(pipeline.reload_routing(ReloadTarget::RuleSet(vec!["DynSet".to_owned()])).await.unwrap());
    assert!(domain_changed.is_cancelled());
    assert!(!domain_safe.is_cancelled());
    assert!(!domain_same.is_cancelled());
    assert!(!ip_changed.is_cancelled());
    assert!(!to_reject.is_cancelled());

    write_reload_test_rules(&paths, "ProxyIp", "REJECT");
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(ip_changed.is_cancelled());
    assert!(to_reject.is_cancelled());
    assert!(!domain_safe.is_cancelled());
    assert!(!domain_same.is_cancelled());

    drop((domain_changed, domain_safe, domain_same, ip_changed, to_reject));
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn register_proc_conn(
    tracker: &ConnectionTracker,
    source_port: u16,
    name: &str,
    path: &str,
) -> crate::tracker::ConnectionGuard {
    tracker.register(
        ConnectionMeta {
            inbound_type: InboundType::Tun,
            network: NetworkType::Tcp,
            host: "stay-direct.example".to_owned(),
            destination_ip: None,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            source_port,
            process_name: Some(name.to_owned()),
            process_path: Some(path.to_owned()),
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
        },
        None,
    )
}

#[tokio::test]
async fn reload_routing_rematches_newly_added_process_path_rule() {
    let dir = temp_data_dir("reload_proc_path");
    let (pipeline, tracker, paths) = setup_reload_pipeline(&dir);
    let target_path = if cfg!(windows) { r"C:\Apps\watched.exe" } else { "/opt/apps/watched" };
    let other_path = if cfg!(windows) { r"C:\Apps\other.exe" } else { "/opt/apps/other" };

    let watched = register_proc_conn(&tracker, 50001, "watched", target_path);
    let other = register_proc_conn(&tracker, 50002, "other", other_path);
    fs::write(
        &paths.rule_yaml,
        format!("rules:\n  - PROCESS-PATH,{target_path},ProxyProc\n  - MATCH,DIRECT\n"),
    )
    .unwrap();
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(watched.is_cancelled());
    assert!(!other.is_cancelled());

    drop((watched, other));
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn push_bytes(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
    push_varint(buf, (u64::from(field) << 3) | 2);
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn write_probe_geodata(paths: &RoutingPaths) {
    let mut domain = Vec::new();
    push_varint(&mut domain, 1 << 3);
    push_varint(&mut domain, 2);
    push_bytes(&mut domain, 2, b"cn.example");
    let mut gs_entry = Vec::new();
    push_bytes(&mut gs_entry, 1, b"CN");
    push_bytes(&mut gs_entry, 2, &domain);
    let mut gs_list = Vec::new();
    push_bytes(&mut gs_list, 1, &gs_entry);
    fs::write(&paths.geosite_dat, gs_list).unwrap();

    let mut cidr = Vec::new();
    push_bytes(&mut cidr, 1, &[223, 5, 5, 0]);
    push_varint(&mut cidr, 2 << 3);
    push_varint(&mut cidr, 24);
    let mut gip_entry = Vec::new();
    push_bytes(&mut gip_entry, 1, b"CN");
    push_bytes(&mut gip_entry, 2, &cidr);
    let mut gip_list = Vec::new();
    push_bytes(&mut gip_list, 1, &gip_entry);
    fs::write(&paths.geoip_dat, gip_list).unwrap();
}

#[tokio::test]
async fn probe_skip_matcher_uses_shared_geodata_on_init_and_reload() {
    let dir = temp_data_dir("probe_geodata_reload");
    let paths = RoutingPaths::from_data_dir(&dir);
    write_probe_geodata(&paths);
    fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyTest\nskip_list:\n  - GEOSITE,cn\n",
    )
    .unwrap();

    let (pipeline, _) = build_test_pipeline(
        &dir,
        Arc::new(FailingDomainResolver),
        ProcessLookupCoordinator::new(),
    );
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "sub.cn.example".to_owned()
            ))
    );
    assert!(
        !pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(
                223, 5, 5, 5
            ))))
    );

    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyTest\nskip_list:\n  - GEOSITE,cn\n  - GEOIP,cn\n",
    )
    .unwrap();
    pipeline.reload_probe_config().await.unwrap();
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "sub.cn.example".to_owned()
            ))
    );
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(
                223, 5, 5, 5
            ))))
    );

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_routing_domain_with_ipv6_dest_ip_still_matches_ipv4_ip_cidr() {
    struct StaticV4Resolver;
    impl crate::routing::DomainResolver for StaticV4Resolver {
        fn resolve(
            &self,
            _domain: &str,
            family_hint: Option<crate::routing::IpFamily>,
        ) -> crate::routing::ResolveFuture {
            assert_eq!(family_hint, None);
            Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]) })
        }
    }

    let dir = temp_data_dir("reload_domain_v6_meta");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - IP-CIDR,203.0.113.0/24,ProxyCidr\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let (pipeline, tracker) = build_test_pipeline(
        &dir,
        Arc::new(StaticV4Resolver),
        ProcessLookupCoordinator::new(),
    );
    let conn = register_tracked_conn(
        &tracker,
        "dual.example",
        Some("2001:db8::1".parse().unwrap()),
        "DIRECT",
    );

    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(conn.is_cancelled());

    drop(conn);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn write_custom_geodata(paths: &RoutingPaths, gs_domain: &str, cn_octet: [u8; 4]) {
    let mut domain = Vec::new();
    push_varint(&mut domain, 1 << 3);
    push_varint(&mut domain, 2);
    push_bytes(&mut domain, 2, gs_domain.as_bytes());
    let mut gs_entry = Vec::new();
    push_bytes(&mut gs_entry, 1, b"CN");
    push_bytes(&mut gs_entry, 2, &domain);
    let mut gs_list = Vec::new();
    push_bytes(&mut gs_list, 1, &gs_entry);
    fs::write(&paths.geosite_dat, gs_list).unwrap();

    let mut cidr = Vec::new();
    push_bytes(&mut cidr, 1, &cn_octet);
    push_varint(&mut cidr, 2 << 3);
    push_varint(&mut cidr, 24);
    let mut gip_entry = Vec::new();
    push_bytes(&mut gip_entry, 1, b"CN");
    push_bytes(&mut gip_entry, 2, &cidr);
    let mut gip_list = Vec::new();
    push_bytes(&mut gip_list, 1, &gip_entry);
    fs::write(&paths.geoip_dat, gip_list).unwrap();
}

#[tokio::test]
async fn reload_geodata_syncs_routing_probe_skip_and_dns_split_together() {
    let dir = temp_data_dir("geodata_three_consumers");
    let paths = RoutingPaths::from_data_dir(&dir);
    write_custom_geodata(&paths, "old-cn.example", [223, 5, 5, 0]);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - GEOSITE,cn,ProxyCn\n  - GEOIP,cn,ProxyCnIp,no-resolve\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyTest\nskip_list:\n  - GEOSITE,cn\n  - GEOIP,cn\n",
    )
    .unwrap();
    let cfg = vague_rule::proxy_config::ProxyConfig::default();
    let pipeline = CorePipeline::new_with_proxy_config(paths.clone(), &cfg);

    let route_domain_new = crate::routing::RouteRequest {
        inbound: crate::routing::InboundKind::Http,
        protocol: crate::routing::FlowProtocol::Tcp,
        domain: Some("www.new-cn-site.example".to_owned()),
        dst_ip: None,
        dst_port: 443,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
        udp_payload: None,
    };
    assert_eq!(pipeline.routing().route(&route_domain_new).await.outbound, "DIRECT");
    assert!(
        !pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "www.new-cn-site.example".to_owned()
            ))
    );
    assert_eq!(
        pipeline
            .dns()
            .split_state()
            .select_group("www.new-cn-site.example.", 1),
        crate::dns::split::DnsGroup::Race
    );

    write_custom_geodata(&paths, "new-cn-site.example", [114, 114, 114, 0]);
    assert!(
        pipeline
            .reload_routing(ReloadTarget::GeoData { force: true })
            .await
            .unwrap()
    );

    assert_eq!(
        pipeline.routing().route(&route_domain_new).await.outbound,
        "ProxyCn"
    );
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "www.new-cn-site.example".to_owned()
            ))
    );
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(
                114, 114, 114, 114
            ))))
    );
    let split = pipeline.dns().split_state();
    assert_eq!(
        split.select_group("www.new-cn-site.example.", 1),
        crate::dns::split::DnsGroup::Default
    );
    assert!(
        split
            .cn_geoip
            .as_ref()
            .unwrap()
            .matches(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    );

    // ReloadAll 同样同步刷新路由规则、探测跳过与 DNS 分流。
    write_custom_geodata(&paths, "all-cn-site.example", [223, 6, 6, 0]);
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    let route_domain_all = crate::routing::RouteRequest {
        inbound: crate::routing::InboundKind::Http,
        protocol: crate::routing::FlowProtocol::Tcp,
        domain: Some("www.all-cn-site.example".to_owned()),
        dst_ip: None,
        dst_port: 443,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
        udp_payload: None,
    };
    assert_eq!(
        pipeline.routing().route(&route_domain_all).await.outbound,
        "ProxyCn"
    );
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "www.all-cn-site.example".to_owned()
            ))
    );
    let split_all = pipeline.dns().split_state();
    assert_eq!(
        split_all.select_group("www.all-cn-site.example.", 1),
        crate::dns::split::DnsGroup::Default
    );
    assert!(
        split_all
            .cn_geoip
            .as_ref()
            .unwrap()
            .matches(IpAddr::V4(Ipv4Addr::new(223, 6, 6, 6)))
    );

    // reload_proxy_config 未改动 dns 时不重编 DnsSplitState（Arc::ptr_eq 相同），改动 dns 后替换。
    let before_split = pipeline.dns().split_state();
    fs::write(&paths.proxy_config_yaml, "routing_mode: rule\n").unwrap();
    pipeline.reload_proxy_config().await.unwrap();
    assert!(Arc::ptr_eq(&before_split, &pipeline.dns().split_state()));

    fs::write(
        &paths.proxy_config_yaml,
        "routing_mode: rule\ndns:\n  default_dns:\n    - 223.5.5.5\n",
    )
    .unwrap();
    pipeline.reload_proxy_config().await.unwrap();
    assert!(!Arc::ptr_eq(&before_split, &pipeline.dns().split_state()));

    // 并发 ReloadGeoData + ReloadProbeConfig / ReloadProxyConfig 不发生旧配置覆盖新状态。
    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyTest\nskip_list:\n  - DOMAIN,concurrent-keep.example\n",
    )
    .unwrap();
    fs::write(
        &paths.proxy_config_yaml,
        "routing_mode: rule\ndns:\n  default_dns:\n    - 223.5.5.5\n  direct_domains:\n    - DOMAIN,concurrent-dns.example\n",
    )
    .unwrap();
    write_custom_geodata(&paths, "concurrent-cn.example", [119, 29, 29, 0]);
    let (r_geo, r_probe, r_proxy) = tokio::join!(
        pipeline.reload_routing(ReloadTarget::GeoData { force: true }),
        pipeline.reload_probe_config(),
        pipeline.reload_proxy_config(),
    );
    r_geo.unwrap();
    r_probe.unwrap();
    r_proxy.unwrap();
    assert!(
        pipeline
            .probe()
            .is_skipped(&crate::probe::ProbeTarget::Domain(
                "concurrent-keep.example".to_owned()
            ))
    );
    assert_eq!(
        pipeline
            .dns()
            .split_state()
            .select_group("concurrent-dns.example.", 1),
        crate::dns::split::DnsGroup::Default
    );
    assert!(
        pipeline
            .dns()
            .split_state()
            .cn_geoip
            .as_ref()
            .unwrap()
            .matches(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)))
    );

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
