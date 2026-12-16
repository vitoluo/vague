use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;

use super::*;
use crate::SsProxyConfig;
use crate::outbound::SsOutbound;
use crate::probe::{ProbeDetector, ProbeEvent, ProbeProtocol, ProbeTrigger, TempProbeCoordinator};
use crate::routing::{
    FlowProtocol, InboundKind, RouteRequest, RoutingEngine, RoutingMode, RoutingPaths, TunExclusions,
};
use crate::tracker::{ConnectionTracker, InboundType};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_probe_persist_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_coordinator(
    routing: &RoutingEngine,
) -> (Arc<ProbeDetector>, Arc<TempProbeCoordinator>) {
    let _ = fs::write(
        &routing.paths().probe_config_yaml,
        "enabled: true\nprobe_proxy: NodeA\n",
    );
    let probe = Arc::new(ProbeDetector::new_from_paths(
        &routing.paths().probe_config_yaml,
        &routing.paths().skip_probe_auto_yaml,
    ));
    let ss = SsOutbound::new(SsProxyConfig::with_user_psks(
        "127.0.0.1:18392".parse::<SocketAddr>().unwrap(),
        "EREREREREREREREREREREQ==",
        [("ProbeProxy".to_owned(), "AAAAAAAAAAAAAAAAAAAAAA==".to_owned())],
    ))
    .unwrap();
    let ss_holder = Arc::new(ArcSwapOption::from_pointee(ss));
    routing.temp_probe_routes().attach_ss_outbound(Arc::clone(&ss_holder));
    let temp = Arc::new(TempProbeCoordinator::new(
        Arc::clone(&probe),
        routing.temp_probe_routes(),
        Arc::new(ConnectionTracker::new()),
        ss_holder,
    ));
    (probe, temp)
}

#[test]
fn formats_rules_and_avoids_provider_name_collisions() {
    assert_eq!(
        format_probe_rule(&ProbeTarget::Domain(" Example.COM. ".to_owned())),
        Some("DOMAIN,example.com".to_owned())
    );
    assert_eq!(
        format_probe_rule(&ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))),
        Some("IP-CIDR,1.2.3.4/32,no-resolve".to_owned())
    );
    let mapped_v6 = Ipv4Addr::new(9, 9, 9, 9).to_ipv6_mapped();
    assert_eq!(
        format_probe_rule(&ProbeTarget::Ip(IpAddr::V6(mapped_v6))),
        Some("IP-CIDR,9.9.9.9/32,no-resolve".to_owned())
    );
    assert_eq!(
        format_probe_rule(&ProbeTarget::Ip(IpAddr::V6(
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        ))),
        Some("IP-CIDR6,2001:db8::1/128,no-resolve".to_owned())
    );

    assert_eq!(pick_unique_provider_name(["other"]), "probe_proxy");
    assert_eq!(
        pick_unique_provider_name(["Probe_Proxy", "probe_proxy_1"]),
        "probe_proxy_2"
    );
}

#[test]
fn load_valid_probe_rules_handles_missing_invalid_bom_and_corrupt_yaml() {
    let dir = temp_dir("load_rules");
    let probe_path = dir.join("probe.yaml");

    assert!(load_valid_probe_rules(&probe_path).is_empty());
    assert!(!probe_path.exists());

    let mixed = "\u{feff}payload:\n  - 'DOMAIN,Example.COM.'\n  - \"domain,example.com\"\n  - 123\n  - bad-line\n  - DOMAIN,bad host\n  - DOMAIN,a.com,DIRECT\n  - IP-CIDR,1.1.1.1/32,no-resolve\n  - IP-CIDR6,2001:db8::1/128,no-resolve\n  - MATCH\n";
    fs::write(&probe_path, mixed.as_bytes()).unwrap();
    assert_eq!(
        load_valid_probe_rules(&probe_path),
        vec![
            "DOMAIN,example.com".to_owned(),
            "IP-CIDR,1.1.1.1/32,no-resolve".to_owned(),
            "IP-CIDR6,2001:db8::1/128,no-resolve".to_owned(),
        ]
    );

    fs::write(&probe_path, b"payload: [unclosed").unwrap();
    assert!(load_valid_probe_rules(&probe_path).is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inject_probe_rule_into_yaml_preserves_providers_and_avoids_duplicates() {
    let base = r#"
rule-providers:
  probe_proxy:
    type: http
    behavior: domain
    url: https://example.com/list.yaml
    interval: 3600
  custom:
    type: file
    behavior: classical
    path: ./custom.yaml
    extra_flag: true
    tags: [a, b]
    meta:
      k: v
rules:
  - DOMAIN,keep.test,DIRECT
  - MATCH,DIRECT
"#;
    let (injected, provider) = inject_probe_rule_into_yaml(base, "ProbeProxy").unwrap();
    assert_eq!(provider, "probe_proxy_1");
    let val: Value = serde_saphyr::from_str(&injected).unwrap();
    assert_eq!(val["rules"][0], "RULE-SET,probe_proxy_1,ProbeProxy");
    assert_eq!(val["rules"][1], "DOMAIN,keep.test,DIRECT");
    assert_eq!(val["rule-providers"]["custom"]["extra_flag"], true);
    assert_eq!(val["rule-providers"]["custom"]["meta"]["k"], "v");
    assert_eq!(val["rule-providers"]["probe_proxy"]["interval"], 3600);

    let (updated, same_provider) = inject_probe_rule_into_yaml(&injected, "ProbeProxy-1").unwrap();
    assert_eq!(same_provider, "probe_proxy_1");
    let val2: Value = serde_saphyr::from_str(&updated).unwrap();
    assert_eq!(val2["rules"].as_array().unwrap().len(), 3);
    assert_eq!(val2["rules"][0], "RULE-SET,probe_proxy_1,ProbeProxy-1");
}

#[test]
fn inject_probe_rule_tolerates_empty_comments_null_fields_and_omitted_format() {
    for empty_case in ["", "# only comment\n", "rule-providers: null\nrules: null\n"] {
        let (yaml, provider) = inject_probe_rule_into_yaml(empty_case, "ProbeProxy").unwrap();
        assert_eq!(provider, "probe_proxy");
        let parsed: Value = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(parsed["rules"][0], "RULE-SET,probe_proxy,ProbeProxy");
        assert_eq!(parsed["rule-providers"]["probe_proxy"]["path"], "../probe.yaml");
    }

    let existing_no_format = "rule-providers:\n  legacy_probe:\n    type: file\n    behavior: classical\n    path: ../probe.yaml\nrules:\n  - MATCH,DIRECT\n";
    let (yaml, provider) = inject_probe_rule_into_yaml(existing_no_format, "ProbeProxy").unwrap();
    assert_eq!(provider, "legacy_probe");
    let parsed: Value = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(parsed["rules"][0], "RULE-SET,legacy_probe,ProbeProxy");
    assert_eq!(parsed["rule-providers"].as_object().unwrap().len(), 1);
}

fn prepare_temp_route(
    routing: &RoutingEngine,
    _probe: &ProbeDetector,
    temp: &TempProbeCoordinator,
    target: &ProbeTarget,
) {
    routing.temp_probe_routes().set_probe_group(Some("ProbeProxy".to_owned()));
    temp.on_probe_event(
        &ProbeEvent {
            target: target.clone(),
            protocol: ProbeProtocol::Tcp,
            trigger: ProbeTrigger::TcpConnectFailed,
            inbound: InboundType::Http,
            connection_id: None,
            flow_id: None,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 50000,
        },
        RoutingMode::Rule,
    );
    assert!(temp.has_temp_route(target));
}

#[tokio::test]
async fn persister_injects_first_then_increments_and_preserves_temp_route_on_write_error() {
    let dir = temp_dir("persister_flow");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let routing = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    let (probe, temp) = make_coordinator(&routing);
    let persister = Arc::new(ProbeRulePersister::new(routing.clone(), Arc::downgrade(&temp)));

    let t1 = ProbeTarget::Domain("first.example".to_owned());
    prepare_temp_route(&routing, &probe, &temp, &t1);
    persister.enqueue(t1.clone());
    persister.wait_idle().await;
    assert!(!temp.has_temp_route(&t1));
    assert_eq!(routing.active_probe_ruleset_provider("ProbeProxy").as_deref(), Some("probe_proxy"));
    assert_eq!(routing.rules_snapshot()[0].rule_type, "RULE-SET");

    let t2 = ProbeTarget::Domain("second.example".to_owned());
    prepare_temp_route(&routing, &probe, &temp, &t2);
    persister.enqueue(t2.clone());
    persister.wait_idle().await;
    assert!(!temp.has_temp_route(&t2));
    assert_eq!(load_valid_probe_rules(&paths.probe_yaml).len(), 2);

    let decision = routing
        .route(&RouteRequest {
            inbound: InboundKind::Http,
            protocol: FlowProtocol::Tcp,
            domain: Some("second.example".to_owned()),
            dst_ip: None,
            dst_port: 443,
            ip_family_hint: None,
            process_name: None,
            process_path: None,
            udp_payload: None,
        })
        .await;
    assert_eq!(decision.outbound, "ProbeProxy");

    // 占住 probe.yaml 路径为目录触发写盘失败，确认保留临时路由且不破坏 rule.yaml。
    let dir_err = temp_dir("persister_err");
    let err_paths = RoutingPaths::from_data_dir(&dir_err);
    let before_rule = "rules:\n  - MATCH,DIRECT\n";
    fs::write(&err_paths.rule_yaml, before_rule).unwrap();
    fs::create_dir_all(&err_paths.probe_yaml).unwrap();
    let err_routing = RoutingEngine::new(err_paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    let (err_probe, err_temp) = make_coordinator(&err_routing);
    let err_persister = Arc::new(ProbeRulePersister::new(err_routing.clone(), Arc::downgrade(&err_temp)));
    let t_err = ProbeTarget::Domain("keep-temp.example".to_owned());
    prepare_temp_route(&err_routing, &err_probe, &err_temp, &t_err);
    err_persister.enqueue(t_err.clone());
    err_persister.wait_idle().await;
    assert!(err_temp.has_temp_route(&t_err));
    assert_eq!(fs::read_to_string(&err_paths.rule_yaml).unwrap(), before_rule);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_err);
}

#[tokio::test]
async fn concurrent_enqueue_and_wait_idle_never_loses_wakeup() {
    let dir = temp_dir("persister_concurrent");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let routing = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    routing.temp_probe_routes().set_probe_group(Some("ProbeProxy".to_owned()));
    let persister = Arc::new(ProbeRulePersister::new(routing, Weak::new()));

    for round in 0..8 {
        for idx in 0..4 {
            persister.enqueue(ProbeTarget::Domain(format!("c-{round}-{idx}.example")));
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), persister.wait_idle())
            .await
            .expect("wait_idle 不得丢失唤醒卡死");
    }
    assert_eq!(load_valid_probe_rules(&paths.probe_yaml).len(), 32);
    let _ = fs::remove_dir_all(&dir);
}
