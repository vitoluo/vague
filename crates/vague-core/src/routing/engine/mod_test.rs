use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::test_support::{
    MapResolver, base_request, sample_v4_ip, temp_data_dir, write_test_geodata,
};
use super::*;

fn setup_all_rules_engine(
    tag: &str,
) -> (
    PathBuf,
    RoutingEngine,
    Arc<AtomicUsize>,
    &'static str,
) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    write_test_geodata(&paths);
    fs::write(
        paths.ruleset_dir.join("local.yaml"),
        "payload:\n  - '+.ruleset.test'\n  - 'sub.other.test'\n",
    )
    .unwrap();
    #[cfg(windows)]
    let proc_path = r"C:\Tools\mytool.exe";
    #[cfg(not(windows))]
    let proc_path = "/usr/local/bin/mytool";
    let rule_yaml = format!(
        r#"
rule-providers:
  LocalDomains:
    type: file
    behavior: domain
    path: local.yaml
rules:
  - DOMAIN,exact.test,DIRECT
  - DOMAIN-SUFFIX,suffix.test,REJECT
  - DOMAIN-KEYWORD,kwmark,REJECT-DROP
  - 'DOMAIN-REGEX,^re-\d{{1,2}}\.test$,ProxyA'
  - GEOSITE,google,ProxyGoogle
  - IP-CIDR,10.10.0.0/16,ProxyCidr,no-resolve
  - IP-CIDR6,2001:db8::/32,ProxyV6
  - GEOIP,CN,DIRECT
  - PROCESS-NAME,special.exe,ProxyProc
  - PROCESS-PATH,{proc_path},ProxyPath
  - RULE-SET,LocalDomains,ProxySet
  - AND,((DOMAIN-SUFFIX,combo.test),(OR,((PORT,443),(NOT,((PROCESS-NAME,bad.exe)))))),ProxyAnd
  - AND,((DOMAIN-SUFFIX,combo.test),(NOT,((PROCESS-NAME,bad.exe)))),ProxyCombo
  - FINAL,ProxyFinal
"#
    );
    fs::write(&paths.rule_yaml, rule_yaml).unwrap();
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let resolver: Arc<dyn DomainResolver> = Arc::new(MapResolver {
        calls: Arc::clone(&dns_calls),
        map: vec![
            ("cn-ip.test", Ok(vec![sample_v4_ip(223, 5, 5, 5)])),
            ("v6.test", Ok(vec!["2001:db8::1".parse().unwrap()])),
            ("fail.test", Err("上游失败")),
        ],
    });
    let engine = RoutingEngine::new(
        paths,
        RoutingMode::Rule,
        TunExclusions::default(),
        Some(resolver),
    );
    (dir, engine, dns_calls, proc_path)
}

#[tokio::test]
async fn matches_domain_regex_geosite_and_builds_snapshot() {
    let (dir, engine, _, _) = setup_all_rules_engine("all_rules_domain");
    let snapshot = engine.rules_snapshot();
    assert_eq!(snapshot.len(), 13);
    assert_eq!(snapshot[4].rule_type, "GEOSITE");
    assert_eq!(snapshot[4].size, 1);
    assert_eq!(snapshot[7].size, 1);
    assert_eq!(snapshot[10].size, 2);
    assert_eq!(snapshot[0].size, -1);

    for (host, outbound, action) in [
        ("exact.test", "DIRECT", RouteAction::Direct),
        ("a.suffix.test", "REJECT", RouteAction::Reject),
        ("has-kwmark-here.org", "REJECT-DROP", RouteAction::RejectDrop),
        ("re-12.test", "ProxyA", RouteAction::Proxy("ProxyA".to_owned())),
        ("mail.google.com", "ProxyGoogle", RouteAction::Proxy("ProxyGoogle".to_owned())),
        ("a.ruleset.test", "ProxySet", RouteAction::Proxy("ProxySet".to_owned())),
    ] {
        let d = engine
            .route(&RouteRequest {
                domain: Some(host.to_owned()),
                ..base_request(InboundKind::Http)
            })
            .await;
        assert_eq!(d.outbound, outbound);
        assert_eq!(d.action, action);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn matches_ip_geoip_no_resolve_and_process_rules() {
    let (dir, engine, dns_calls, proc_path) = setup_all_rules_engine("all_rules_ip_proc");
    let before = dns_calls.load(Ordering::SeqCst);
    let fail = engine
        .route(&RouteRequest {
            domain: Some("fail.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(fail.outbound, "ProxyFinal");
    assert!(dns_calls.load(Ordering::SeqCst) > before);

    let cidr = engine
        .route(&RouteRequest {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1))),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(cidr.outbound, "ProxyCidr");

    let v6 = engine
        .route(&RouteRequest {
            domain: Some("v6.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(v6.outbound, "ProxyV6");
    assert_eq!(v6.resolved_ips, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);

    let cn = engine
        .route(&RouteRequest {
            domain: Some("cn-ip.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(cn.outbound, "DIRECT");
    assert_eq!(cn.rule_type, "GEOIP");

    let p_name = engine
        .route(&RouteRequest {
            process_name: Some("SPECIAL.EXE".to_owned()),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(p_name.outbound, "ProxyProc");
    let p_path = engine
        .route(&RouteRequest {
            process_path: Some(proc_path.to_owned()),
            ..base_request(InboundKind::Tun)
        })
        .await;
    assert_eq!(p_path.outbound, "ProxyPath");

    let combo = engine
        .route(&RouteRequest {
            domain: Some("api.combo.test".to_owned()),
            process_name: Some("good.exe".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(combo.outbound, "ProxyCombo");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn routing_mode_and_rule_snapshot_entry_round_trip_serde() {
    for mode in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
        let yaml = serde_saphyr::to_string(&mode).unwrap();
        let decoded: RoutingMode = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(decoded, mode);
    }

    let entry = RuleSnapshotEntry {
        index: 7,
        rule_type: "RULE-SET".to_owned(),
        payload: "LocalDomains".to_owned(),
        outbound: "ProxyA".to_owned(),
        size: 42,
    };
    let yaml = serde_saphyr::to_string(&entry).unwrap();
    let decoded: RuleSnapshotEntry = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(decoded, entry);
}

#[tokio::test]
async fn skips_invalid_process_path_without_panicking_and_supports_regex_char_class_logic() {
    let dir = temp_data_dir("invalid_proc_and_regex");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        paths.ruleset_dir.join("classical.list"),
        "AND,((DOMAIN-REGEX,^foo[-(]bar\\.example$),(DOMAIN-SUFFIX,example))\n",
    )
    .unwrap();
    fs::write(
        &paths.rule_yaml,
        "rule-providers:\n  RegexLogicSet:\n    type: file\n    behavior: classical\n    format: text\n    path: classical.list\nrules:\n  - PROCESS-PATH,C:\\,DIRECT\n  - RULE-SET,RegexLogicSet,ProxyRegex\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let engine = RoutingEngine::new(paths, RoutingMode::Rule, TunExclusions::default(), None);
    assert_eq!(engine.rules_snapshot().len(), 2);
    assert_eq!(engine.rules_snapshot()[0].size, 1);

    for host in ["foo(bar.example", "foo-bar.example"] {
        let d = engine
            .route(&RouteRequest {
                domain: Some(host.to_owned()),
                ..base_request(InboundKind::Http)
            })
            .await;
        assert_eq!(d.outbound, "ProxyRegex");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn missing_process_info_does_not_trigger_not_process_rules() {
    let dir = temp_data_dir("missing_proc_not");
    let paths = RoutingPaths::from_data_dir(&dir);
    #[cfg(windows)]
    let blocked_path = r"C:\Apps\blocked.exe";
    #[cfg(not(windows))]
    let blocked_path = "/opt/apps/blocked";

    fs::write(
        &paths.rule_yaml,
        format!(
            "rules:\n  - AND,((DOMAIN-SUFFIX,combo.test),(NOT,((PROCESS-NAME,bad.exe)))),ProxyCombo\n  - NOT,((PROCESS-NAME,blocked.exe)),ProxyNotProc\n  - NOT,((PROCESS-PATH,{blocked_path})),ProxyNotPath\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();

    let engine = RoutingEngine::new(paths, RoutingMode::Rule, TunExclusions::default(), None);
    let missing = engine
        .route(&RouteRequest {
            domain: Some("api.combo.test".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(missing.outbound, "DIRECT");

    let known = engine
        .route(&RouteRequest {
            domain: Some("api.combo.test".to_owned()),
            process_name: Some("good.exe".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(known.outbound, "ProxyCombo");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn preserves_logic_rules_with_regex_char_classes_and_escapes_through_engine_load() {
    let dir = temp_data_dir("regex_logic");
    let paths = RoutingPaths::from_data_dir(&dir);
    let rule_yaml = r#"
rules:
  - 'AND,((DOMAIN-REGEX,^foo[-(]bar\.example$),(DOMAIN-SUFFIX,example)),ProxyRegexClass'
  - 'AND,((DOMAIN-REGEX,^alpha\(1\)\.example$),(NOT,((DOMAIN,blocked.example)))),ProxyRegexEscape'
  - 'OR,((DOMAIN-REGEX,^foo[a)b]{1,2}\.example$),(DOMAIN,fallback.example)),ProxyRegexComma'
  - MATCH,DIRECT
"#;
    fs::write(&paths.rule_yaml, rule_yaml).unwrap();

    let engine = RoutingEngine::new(paths, RoutingMode::Rule, TunExclusions::default(), None);
    assert_eq!(engine.rules_snapshot().len(), 4);

    for (domain, expected) in [
        ("foo(bar.example", "ProxyRegexClass"),
        ("foo-bar.example", "ProxyRegexClass"),
        ("alpha(1).example", "ProxyRegexEscape"),
        ("foo)b.example", "ProxyRegexComma"),
        ("fallback.example", "ProxyRegexComma"),
        ("other.example", "DIRECT"),
    ] {
        let decision = engine
            .route(&RouteRequest {
                inbound: InboundKind::Http,
                protocol: FlowProtocol::Tcp,
                domain: Some(domain.to_owned()),
                dst_ip: None,
                dst_port: 443,
                ip_family_hint: None,
                process_name: None,
                process_path: None,
                udp_payload: None,
            })
            .await;
        assert_eq!(decision.outbound, expected, "domain={domain}");
    }

    let _ = fs::remove_dir_all(&dir);
}
