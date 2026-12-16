use super::*;
use std::fs;

#[test]
fn keeps_all_supported_rule_types_case_insensitively() {
    let merged = serde_json::json!({
        "rules": [
            "domain,a.com,Proxy",
            "Domain-Suffix,b.com,Proxy",
            "DOMAIN-KEYWORD,google,Proxy",
            "DOMAIN-REGEX,^foo.*,Proxy",
            "GEOSITE,cn,DIRECT",
            "IP-CIDR,1.1.1.0/24,DIRECT,no-resolve",
            "ip-cidr6,::1/128,DIRECT",
            "GEOIP,CN,DIRECT",
            "PROCESS-NAME,curl,DIRECT",
            "PROCESS-PATH,/usr/bin/curl,DIRECT",
            "RULE-SET,ads,REJECT",
            "AND,((DOMAIN,x.com),(NOT,((GEOIP,CN)))),Proxy",
            "OR,((DOMAIN-SUFFIX,y.com),(IP-CIDR,10.0.0.0/8)),DIRECT",
            "NOT,((PROCESS-NAME,ssh)),Proxy",
            "FINAL,DIRECT",
            "match,Proxy"
        ],
        "rule-providers": {
            "ads": {"type": "http", "behavior": "domain"}
        }
    });

    let providers = filter_rule_providers(&merged);
    let kept = filter_rules(&merged, &providers);
    assert_eq!(kept.len(), 16);
}

#[test]
fn filters_unsupported_rules_and_invalid_logic_rules() {
    let merged = serde_json::json!({
        "rules": [
            "DST-PORT,443,Proxy",
            "SRC-IP-CIDR,192.168.1.0/24,DIRECT",
            "AND,((DOMAIN,a.com),(DST-PORT,443)),Proxy",
            "OR,((DOMAIN,a.com),(AND,((DOMAIN-SUFFIX,b.com),(NETWORK,tcp)))),Proxy",
            "NOT,((DOMAIN,a.com),(DOMAIN,b.com)),Proxy",
            "AND,((DOMAIN,a.com)),",
            "AND,((MATCH,DIRECT)),Proxy",
            "AND,(DOMAIN,a.com),Proxy",
            "DOMAIN,valid.com,DIRECT",
            123
        ]
    });

    let providers = filter_rule_providers(&merged);
    let kept = filter_rules(&merged, &providers);
    assert_eq!(kept, vec![serde_json::json!("DOMAIN,valid.com,DIRECT")]);
}

#[test]
fn filters_rule_providers_by_type_behavior_and_format() {
    let merged = serde_json::json!({
        "rule-providers": {
            "http_yaml": {
                "type": "http",
                "behavior": "domain",
                "format": "yaml",
                "url": "https://example.com/domain.yaml"
            },
            "file_default_format": {
                "type": "FILE",
                "behavior": "IPCIDR",
                "path": "./rules/ip.yaml"
            },
            "http_text": {
                "type": "http",
                "behavior": "classical",
                "format": "TEXT"
            },
            "unsupported_mrs": {
                "type": "http",
                "behavior": "domain",
                "format": "mrs"
            },
            "unsupported_type": {
                "type": "inline",
                "behavior": "domain"
            },
            "unsupported_behavior": {
                "type": "http",
                "behavior": "unknown"
            }
        }
    });

    let kept = filter_rule_providers(&merged);
    assert_eq!(kept.len(), 3);
    assert!(kept.contains_key("http_yaml"));
    assert!(kept.contains_key("file_default_format"));
    assert!(kept.contains_key("http_text"));
    assert!(!kept.contains_key("unsupported_mrs"));
    assert!(!kept.contains_key("unsupported_type"));
    assert!(!kept.contains_key("unsupported_behavior"));
}

#[test]
fn writes_filtered_plaintext_and_empty_rule_yaml() {
    let dir = std::env::temp_dir().join(format!("vague_rule_extract_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let merged = serde_json::json!({
        "mixed-port": 7890,
        "proxies": [{"name": "p1"}],
        "rules": ["DST-PORT,80,DIRECT", "DOMAIN,example.com,Proxy", "MATCH,DIRECT"],
        "rule-providers": {
            "ok": {"type": "http", "behavior": "domain"},
            "bad": {"type": "http", "behavior": "domain", "format": "mrs"}
        }
    });

    let returned = extract_rules(&merged).unwrap();
    let rule_path = dir.join(RULE_YAML_PATH);
    assert!(!rule_path.exists(), "纯内存提取不应写入磁盘");
    write_rule_yaml(&rule_path, &returned).unwrap();
    let written = fs::read_to_string(&rule_path).unwrap();
    assert_eq!(returned, written);
    let parsed: Value = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(
        parsed["rules"],
        serde_json::json!(["DOMAIN,example.com,Proxy", "MATCH,DIRECT"])
    );
    assert!(parsed["rule-providers"].get("ok").is_some());
    assert!(parsed["rule-providers"].get("bad").is_none());
    assert!(parsed.get("proxies").is_none());

    write_empty_rules(&dir).unwrap();
    let empty_written = fs::read_to_string(dir.join(RULE_YAML_PATH)).unwrap();
    let empty_parsed: Value = serde_saphyr::from_str(&empty_written).unwrap();
    assert_eq!(empty_parsed["rules"], serde_json::json!([]));
    assert!(empty_parsed.get("rule-providers").is_none());
}

#[test]
fn removes_direct_and_logic_rules_referencing_filtered_or_missing_providers() {
    let dir = std::env::temp_dir().join(format!(
        "vague_rule_extract_provider_ref_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let merged = serde_json::json!({
        "rule-providers": {
            "valid_yaml": {"type": "http", "behavior": "domain", "format": "yaml"},
            "valid_text": {"type": "file", "behavior": "ipcidr", "format": "text"},
            "mrs_set": {"type": "http", "behavior": "domain", "format": "mrs"},
            "inline_set": {"type": "inline", "behavior": "classical"}
        },
        "rules": [
            "RULE-SET,valid_yaml,REJECT",
            "RULE-SET,mrs_set,REJECT",
            "rule-set, mrs_set , Proxy, no-resolve",
            "RULE-SET,undefined_set,Proxy",
            "AND,((DOMAIN,a.com),(RULE-SET,mrs_set)),Proxy",
            "OR,((RULE-SET,valid_yaml),(RULE-SET,inline_set)),Proxy",
            "NOT,((RULE-SET,mrs_set)),DIRECT",
            "AND,((DOMAIN,ok.com),(NOT,((RULE-SET,undefined_set)))),Proxy",
            "AND,((DOMAIN,ok.com),(NOT,((RULE-SET,valid_text,no-resolve)))),Proxy",
            "OR,((RULE-SET,valid_yaml),(IP-CIDR,10.0.0.0/8)),DIRECT"
        ]
    });

    let returned = extract_rules(&merged).unwrap();
    let rule_path = dir.join(RULE_YAML_PATH);
    write_rule_yaml(&rule_path, &returned).unwrap();
    let written = fs::read_to_string(&rule_path).unwrap();
    assert_eq!(returned, written);
    let parsed: Value = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(
        parsed["rules"],
        serde_json::json!([
            "RULE-SET,valid_yaml,REJECT",
            "AND,((DOMAIN,ok.com),(NOT,((RULE-SET,valid_text,no-resolve)))),Proxy",
            "OR,((RULE-SET,valid_yaml),(IP-CIDR,10.0.0.0/8)),DIRECT"
        ])
    );
    assert!(parsed["rule-providers"].get("valid_yaml").is_some());
    assert!(parsed["rule-providers"].get("valid_text").is_some());
    assert!(parsed["rule-providers"].get("mrs_set").is_none());
    assert!(parsed["rule-providers"].get("inline_set").is_none());
}

#[test]
fn atomically_replaces_rule_yaml_without_temp_leftovers_and_keeps_empty_yaml_parseable() {
    let dir =
        std::env::temp_dir().join(format!("vague_rule_extract_atomic_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let first = serde_json::json!({
        "rules": ["DOMAIN,first.example,DIRECT", "MATCH,DIRECT"]
    });
    let second = serde_json::json!({
        "rules": ["DOMAIN,second.example,Proxy", "MATCH,DIRECT"]
    });

    let rule_path = dir.join(RULE_YAML_PATH);
    let first_yaml = extract_rules(&first).unwrap();
    let second_yaml = extract_rules(&second).unwrap();
    write_rule_yaml(&rule_path, &first_yaml).unwrap();
    write_rule_yaml(&rule_path, &second_yaml).unwrap();
    let written = fs::read_to_string(&rule_path).unwrap();
    let parsed_second = vague_core::routing::parser::parse_rule_yaml(&written).unwrap();
    assert_eq!(parsed_second.rules.len(), 2);
    assert_eq!(parsed_second.rules[0].payload, "second.example");

    write_empty_rules(&dir).unwrap();
    let empty_written = fs::read_to_string(dir.join(RULE_YAML_PATH)).unwrap();
    let parsed_empty = vague_core::routing::parser::parse_rule_yaml(&empty_written).unwrap();
    assert!(parsed_empty.rules.is_empty());

    let data_entries: Vec<_> = fs::read_dir(dir.join("data"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(data_entries, vec!["rule.yaml".to_owned()]);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn preserves_logic_rules_with_regex_char_classes_and_escapes_through_engine_load() {
    use vague_core::routing::{
        FlowProtocol, InboundKind, RouteRequest, RoutingEngine, RoutingMode, RoutingPaths,
        TunExclusions,
    };

    let dir = std::env::temp_dir().join(format!(
        "vague_rule_extract_regex_logic_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let merged = serde_json::json!({
        "rules": [
            r"AND,((DOMAIN-REGEX,^foo[-(]bar\.example$),(DOMAIN-SUFFIX,example)),ProxyRegexClass",
            r"AND,((DOMAIN-REGEX,^alpha\(1\)\.example$),(NOT,((DOMAIN,blocked.example)))),ProxyRegexEscape",
            r"OR,((DOMAIN-REGEX,^foo[a)b]{1,2}\.example$),(DOMAIN,fallback.example)),ProxyRegexComma",
            "MATCH,DIRECT"
        ]
    });

    let returned = extract_rules(&merged).unwrap();
    let rule_path = dir.join(RULE_YAML_PATH);
    write_rule_yaml(&rule_path, &returned).unwrap();
    let written = fs::read_to_string(&rule_path).unwrap();
    assert_eq!(returned, written);
    let parsed = vague_core::routing::parser::parse_rule_yaml(&written).unwrap();
    assert_eq!(parsed.rules.len(), 4);

    let engine = RoutingEngine::new(
        RoutingPaths::from_data_dir(dir.join("data")),
        RoutingMode::Rule,
        TunExclusions::default(),
        None,
    );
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

#[test]
fn extract_rules_with_probe_injects_provider_and_avoids_name_collision() {
    let merged = serde_json::json!({
        "rule-providers": {
            "Probe_Proxy": {"type": "http", "behavior": "domain"}
        },
        "rules": ["DOMAIN,a.com,DIRECT", "MATCH,DIRECT"]
    });

    let without_probe = extract_rules_with_probe(&merged, None).unwrap();
    let parsed_without: Value = serde_saphyr::from_str(&without_probe).unwrap();
    assert_eq!(
        parsed_without["rules"],
        serde_json::json!(["DOMAIN,a.com,DIRECT", "MATCH,DIRECT"])
    );
    assert!(parsed_without["rule-providers"].get("probe_proxy_1").is_none());

    let with_probe = extract_rules_with_probe(&merged, Some("ProbeProxy")).unwrap();
    let parsed_with: Value = serde_saphyr::from_str(&with_probe).unwrap();
    assert_eq!(
        parsed_with["rules"],
        serde_json::json!([
            "RULE-SET,probe_proxy_1,ProbeProxy",
            "DOMAIN,a.com,DIRECT",
            "MATCH,DIRECT"
        ])
    );
    assert_eq!(
        parsed_with["rule-providers"]["probe_proxy_1"],
        serde_json::json!({
            "type": "file",
            "behavior": "classical",
            "format": "yaml",
            "path": "../probe.yaml"
        })
    );
}
