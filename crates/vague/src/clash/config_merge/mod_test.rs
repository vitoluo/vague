use std::fs;
use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use crate::config::app_config::AppConfig;
use crate::config::crypto;
use crate::consts::{CLASH_DATA_DIR, CONFIGS_DIR, RULE_YAML_PATH};

use crate::config::proxy_config::DnsConfig;
use super::controlled::managed_dns_value;
use super::test_support::{build_candidate, enabled_entry, setup_root_dirs};
use super::{ControlledListener, ControllerEndpoint, RuntimeCandidate, SensitiveString, merge_config};

fn prepare_merge_order_fixture(root: &std::path::Path) {
    let encrypted_c1 = crypto::encrypt(
        root,
        "foo: from-base\nbar: 1\nexternal-ui-name: inherited-ui-name\ninterface-name: eth0\nsome-list:\n  - a\n  - b\nrules:\n  - DST-PORT,443,Proxy\n  - DOMAIN,base.com,Proxy\n",
    )
    .unwrap();
    let encrypted_c0 = crypto::encrypt(
        root,
        "foo: from-priority\nanother: 2\nsome-list::^:\n  - z\nrules::^:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    fs::write(root.join(CONFIGS_DIR).join("c1.yaml"), encrypted_c1).unwrap();
    fs::write(root.join(CONFIGS_DIR).join("c0.yaml"), encrypted_c0).unwrap();
}

fn assert_merge_order_candidate(root: &std::path::Path, candidate: &RuntimeCandidate) {
    let value: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();
    assert_eq!(value["foo"].as_str(), Some("from-priority"));
    assert_eq!(value["bar"].as_i64(), Some(1));
    assert_eq!(value["another"].as_i64(), Some(2));
    assert_eq!(value["some-list"], serde_json::json!(["z", "a", "b"]));
    assert_eq!(value["listeners"][0]["port"].as_u64(), Some(7890));
    for key in [
        "mixed-port",
        "external-ui",
        "external-ui-url",
        "external-ui-name",
        "interface-name",
    ] {
        assert!(value.get(key).is_none());
    }
    assert_eq!(value["external-controller"].as_str(), Some("127.0.0.1:7891"));
    assert!(!root.join(CLASH_DATA_DIR).join("config.yaml").exists());
    // 确认合并阶段仅在内存提取过滤后的规则，不提前覆写磁盘 data/rule.yaml。
    assert!(!root.join(RULE_YAML_PATH).exists());
    assert_eq!(candidate.rule_yaml_path(), root.join(RULE_YAML_PATH));
    let rule_val: Value = serde_saphyr::from_str(candidate.rule_yaml()).unwrap();
    assert_eq!(
        rule_val["rules"],
        serde_json::json!(["MATCH,DIRECT", "DOMAIN,base.com,Proxy"])
    );
}

#[test]
fn merge_order_and_removal_are_applied() {
    let root = setup_root_dirs(
        "merge",
        "external-ui: ui\nexternal-ui-url: https://example.com/ui.zip\nexternal-controller: fixed\nsecret: fixed\n",
    );
    let mut key = [0_u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut key);
    crypto::with_test_key(key, || {
        prepare_merge_order_fixture(&root);
        let mut cfg = AppConfig::default();
        cfg.configs
            .push(enabled_entry(format!("{CONFIGS_DIR}/c1.yaml"), 1));
        cfg.configs
            .push(enabled_entry(format!("{CONFIGS_DIR}/c0.yaml"), 5));
        let candidate = build_candidate(&root, &cfg, 7890);
        assert_merge_order_candidate(&root, &candidate);
    });
}

#[test]
fn config_sort_merges_in_ascending_order() {
    let root = setup_root_dirs("config_order", "external-ui: ui\n");
    fs::write(root.join(CONFIGS_DIR).join("a.yaml"), "conflict: A\n").unwrap();
    fs::write(root.join(CONFIGS_DIR).join("b.yaml"), "conflict: B\n").unwrap();

    let mut cfg = AppConfig::default();
    cfg.configs
        .push(enabled_entry(format!("{CONFIGS_DIR}/a.yaml"), 0));
    cfg.configs
        .push(enabled_entry(format!("{CONFIGS_DIR}/b.yaml"), 1));

    let output = build_candidate(&root, &cfg, 7890);
    let value: Value = serde_saphyr::from_str(output.yaml()).unwrap();
    assert_eq!(value["conflict"].as_str(), Some("B"));
}

#[test]
fn merge_strips_tun_dns_rules_and_rule_providers_and_forces_controlled_fields() {
    let root = setup_root_dirs(
        "tun",
        "external-ui: ui\nmode: global\ngeodata-mode: false\ngeo-auto-update: false\ngeo-update-interval: 24\ngeox-url:\n  geoip: https://example.com/geoip.dat\ndns:\n  enable: true\ntun:\n  enable: true\nrule-providers:\n  ads:\n    type: http\n    behavior: domain\nrules:\n  - DOMAIN,tampered.example,DIRECT\n",
    );

    let mut cfg = AppConfig::default();
    cfg.proxy_status.tun = true;
    let output = build_candidate(&root, &cfg, 7890);
    let value: Value = serde_saphyr::from_str(output.yaml()).unwrap();
    assert_eq!(value["mode"].as_str(), Some("rule"));
    for key in [
        "geodata-mode",
        "geo-auto-update",
        "geo-update-interval",
        "geox-url",
    ] {
        assert!(value.get(key).is_none(), "托管合并应移除键 {key}");
    }
    assert_eq!(value["geodata-loader"].as_str(), Some("memconservative"));
    assert_eq!(value["allow-lan"].as_bool(), Some(false));
    assert!(value.get("tun").is_none());
    assert_eq!(value["dns"], managed_dns_value(&DnsConfig::default()));
    assert!(value.get("rule-providers").is_none());
    assert_eq!(
        value["rules"],
        serde_json::json!(["IN-USER,u0,GLOBAL", "MATCH,REJECT"])
    );
}

#[test]
fn normalizes_all_inbound_settings_after_merge() {
    let root = setup_root_dirs(
        "null_ports",
        "external-ui: ui\nport: 7890\nsocks-port: 7891\nmixed-port: 7892\nredir-port: 7893\ntproxy-port: 7894\nbind-address: 0.0.0.0\nallow-lan: true\ntun:\n  enable: true\ndns:\n  enable: true\n",
    );

    let output = build_candidate(&root, &AppConfig::default(), 45678);
    let value: Value = serde_saphyr::from_str(output.yaml()).unwrap();

    assert!(value.get("port").is_none());
    assert!(value.get("socks-port").is_none());
    assert!(value.get("redir-port").is_none());
    assert!(value.get("tproxy-port").is_none());
    assert_eq!(value["listeners"][0]["port"].as_u64(), Some(45678));
    assert!(value.get("bind-address").is_none());
    assert_eq!(value["allow-lan"].as_bool(), Some(false));
    assert!(value.get("tun").is_none());
    assert_eq!(value["dns"], managed_dns_value(&DnsConfig::default()));
}

#[test]
fn runtime_candidate_is_memory_only_and_does_not_touch_legacy_file() {
    let root = setup_root_dirs("memory_runtime", "external-ui: ui\n");
    let legacy_path = root.join(CLASH_DATA_DIR).join("config.yaml");
    fs::write(&legacy_path, "user-owned-old-runtime-file\n").unwrap();
    let before = fs::read(&legacy_path).unwrap();

    let candidate = build_candidate(&root, &AppConfig::default(), 7890);
    assert!(!candidate.yaml().trim().is_empty());
    assert_eq!(fs::read(legacy_path).unwrap(), before);
}

#[test]
fn final_merge_removes_only_top_level_frontend_auth_and_all_uncontrolled_entries() {
    let root = setup_root_dirs(
        "controlled_surface",
        "authentication:\n  - user: outside\n    pass: keep-no-application-policy\nskip-auth-prefixes: [127.0.0.1/32]\nport: 9999\nexternal-controller-unix: /tmp/uncontrolled.sock\nexternal-controller-pipe: bad-pipe\nexternal-controller-tls: 127.0.0.1:9000\nexternal-controller-routing-mark: 17\nlisteners:\n  - name: injected\n    type: socks\nss-config:\n  - listen: 0.0.0.0\n    port: 9001\nproxies:\n  - name: remote\n    type: ss\n    password: preserve-remote-password\n",
    );
    let candidate = build_candidate(&root, &AppConfig::default(), 7890);
    let value: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();
    for key in [
        "authentication",
        "skip-auth-prefixes",
        "ss-config",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-routing-mark",
    ] {
        assert!(value.get(key).is_none());
    }
    assert_eq!(value["listeners"].as_array().unwrap().len(), 1);
    assert_eq!(value["listeners"][0]["type"].as_str(), Some("shadowsocks"));
    assert_eq!(value["listeners"][0]["listen"].as_str(), Some("127.0.0.1"));
    assert_eq!(value["listeners"][0]["udp"].as_bool(), Some(true));
    assert_eq!(
        value["proxies"][0]["password"].as_str(),
        Some("preserve-remote-password")
    );
}

fn listener_user_tuples(candidate: &RuntimeCandidate) -> Vec<(String, String, String)> {
    candidate
        .listener()
        .users()
        .iter()
        .map(|u| {
            (
                u.target().to_owned(),
                u.username().to_owned(),
                u.password().expose().to_owned(),
            )
        })
        .collect()
}

fn assert_initial_multi_user_candidate(
    first: &RuntimeCandidate,
    first_users: &[(String, String, String)],
) {
    let pairs: Vec<(&str, &str)> = first_users
        .iter()
        .map(|(t, u, _)| (t.as_str(), u.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("GLOBAL", "u0"),
            ("GroupA", "u1"),
            ("GroupB", "u2"),
            ("ProbeProxy", "u3"),
            ("NodeB", "u4"),
        ]
    );
    let first_val: Value = serde_saphyr::from_str(first.yaml()).unwrap();
    let users_map = first_val["listeners"][0]["users"].as_object().unwrap();
    assert_eq!(users_map.len(), 5);
    assert_eq!(first.probe_group_name(), Some("ProbeProxy"));
    assert!(first.has_probe_member("GroupA"));
    assert!(first.has_probe_member("NodeB"));
    for (target, username, psk) in first_users {
        assert_eq!(users_map[username].as_str(), Some(psk.as_str()));
        assert_eq!(STANDARD.decode(psk).unwrap().len(), 16);
        assert_ne!(psk, first.controller().secret().expose());
        assert!(
            first_val["rules"]
                .as_array()
                .unwrap()
                .contains(&Value::String(format!("IN-USER,{username},{target}")))
        );
    }
    assert_eq!(
        first_val["rules"].as_array().unwrap().last(),
        Some(&Value::String("MATCH,REJECT".to_owned()))
    );
}

#[test]
fn generates_multi_user_ss2022_and_reuses_credentials_on_hot_reload() {
    let root = setup_root_dirs("multi_user_reload", "external-ui: ui\n");
    let initial_yaml = "proxies:\n  - name: NodeA\n    type: direct\n  - name: NodeB\n    type: direct\n  - name: UnusedNode\n    type: direct\nproxy-groups:\n  - name: GroupA\n    type: select\n    proxies: [NodeA]\n  - name: GroupB\n    type: select\n    proxies: [NodeB]\nrules:\n  - DOMAIN,a.example,GroupA\n  - DOMAIN,b.example,NodeB\n  - DOMAIN,ghost.example,MissingTarget\n  - DOMAIN,direct.example,DIRECT\n  - DOMAIN,reject.example,REJECT\n  - MATCH,GroupA\n";
    fs::write(root.join(CONFIGS_DIR).join("sub.yaml"), initial_yaml).unwrap();
    let mut cfg = AppConfig::default();
    cfg.configs
        .push(enabled_entry(format!("{CONFIGS_DIR}/sub.yaml"), 0));

    let first = build_candidate(&root, &cfg, 17890);
    let first_users = listener_user_tuples(&first);
    assert_initial_multi_user_candidate(&first, &first_users);

    // 热更新删除 GroupB、新增 GroupC 与规则直引 NodeA，验证已有凭据复用且 uN 编号顺延不碰撞。
    let updated_yaml = "proxies:\n  - name: NodeA\n    type: direct\n  - name: NodeB\n    type: direct\nproxy-groups:\n  - name: GroupA\n    type: select\n    proxies: [NodeA]\n  - name: GroupC\n    type: select\n    proxies: [NodeB]\nrules:\n  - DOMAIN,a.example,GroupA\n  - DOMAIN,a2.example,NodeA\n  - DOMAIN,b.example,NodeB\n  - MATCH,GroupC\n";
    fs::write(root.join(CONFIGS_DIR).join("sub.yaml"), updated_yaml).unwrap();
    let second = merge_config(
        &root,
        &cfg,
        first.listener().as_ref().clone(),
        first.controller().as_ref().clone(),
    )
    .unwrap();
    let second_users = listener_user_tuples(&second);
    let pairs: Vec<(&str, &str)> = second_users
        .iter()
        .map(|(t, u, _)| (t.as_str(), u.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("GLOBAL", "u0"),
            ("GroupA", "u1"),
            ("GroupC", "u5"),
            ("ProbeProxy", "u3"),
            ("NodeA", "u6"),
            ("NodeB", "u4"),
        ]
    );
    assert_eq!(second_users[0].2, first_users[0].2);
    assert_eq!(second_users[1].2, first_users[1].2);
    assert_eq!(second_users[3].2, first_users[3].2);
    assert_eq!(second_users[5].2, first_users[4].2);
    assert_eq!(
        second.listener().password().expose(),
        first.listener().password().expose()
    );
}

#[test]
fn merge_config_failure_preserves_existing_rule_yaml() {
    let root = setup_root_dirs("merge_preserves_rule", "external-ui: ui\n");
    fs::create_dir_all(root.join("data")).unwrap();
    let existing_rule = "rules:\n  - DOMAIN,keep.example,DIRECT\n";
    fs::write(root.join(RULE_YAML_PATH), existing_rule).unwrap();

    let mut cfg = AppConfig::default();
    cfg.configs
        .push(enabled_entry(format!("{CONFIGS_DIR}/missing.yaml"), 0));
    let listener = ControlledListener::new(
        "vague-managed".into(),
        SocketAddr::from(([127, 0, 0, 1], 18890)),
        SensitiveString::new(STANDARD.encode([3_u8; 16])).unwrap(),
    )
    .unwrap();
    let controller = ControllerEndpoint::new(
        SocketAddr::from(([127, 0, 0, 1], 18891)),
        SensitiveString::new(STANDARD.encode([4_u8; 32])).unwrap(),
    )
    .unwrap();

    assert!(merge_config(&root, &cfg, listener, controller).is_err());
    assert_eq!(
        fs::read_to_string(root.join(RULE_YAML_PATH)).unwrap(),
        existing_rule
    );
}

#[test]
fn merged_mihomo_yaml_preserves_source_log_level_and_ipv6() {
    let root = setup_root_dirs("log_level_preserve", "log-level: \" WARNING \"\nipv6: true\n");
    let candidate = build_candidate(&root, &AppConfig::default(), 18914);
    let yaml: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();
    assert_eq!(yaml["log-level"].as_str(), Some(" WARNING "));
    assert_eq!(yaml["ipv6"].as_bool(), Some(true));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn merge_skips_probe_group_injection_when_no_members_exist() {
    let root = setup_root_dirs("no_probe_members", "external-ui: ui\n");
    fs::create_dir_all(root.join("data").join("ruleset")).unwrap();
    let probe_content = "payload:\n  - DOMAIN,keep-on-disk.test\n";
    fs::write(root.join(crate::consts::PROBE_YAML_PATH), probe_content).unwrap();

    let candidate = build_candidate(&root, &AppConfig::default(), 18914);
    assert_eq!(candidate.probe_group_name(), None);
    let value: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();
    assert!(value.get("proxy-groups").is_none());
    let rule_val: Value = serde_saphyr::from_str(candidate.rule_yaml()).unwrap();
    assert_eq!(rule_val["rules"], serde_json::json!([]));
    assert!(rule_val.get("rule-providers").is_none());
    assert_eq!(
        fs::read_to_string(root.join(crate::consts::PROBE_YAML_PATH)).unwrap(),
        probe_content
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn merge_injects_probe_ruleset_only_when_probe_yaml_has_valid_rules() {
    let root = setup_root_dirs("probe_rule_inject", "external-ui: ui\n");
    fs::create_dir_all(root.join("data").join("ruleset")).unwrap();
    fs::write(
        root.join(CONFIGS_DIR).join("sub.yaml"),
        "proxies:\n  - name: NodeA\n    type: direct\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let mut cfg = AppConfig::default();
    cfg.configs.push(enabled_entry(format!("{CONFIGS_DIR}/sub.yaml"), 0));

    let without_file = build_candidate(&root, &cfg, 18915);
    assert_eq!(
        serde_saphyr::from_str::<Value>(without_file.rule_yaml()).unwrap()["rules"],
        serde_json::json!(["MATCH,DIRECT"])
    );

    let corrupt = "payload: [broken";
    fs::write(root.join(crate::consts::PROBE_YAML_PATH), corrupt).unwrap();
    let with_corrupt = build_candidate(&root, &cfg, 18916);
    assert_eq!(
        serde_saphyr::from_str::<Value>(with_corrupt.rule_yaml()).unwrap()["rules"],
        serde_json::json!(["MATCH,DIRECT"])
    );
    assert_eq!(
        fs::read_to_string(root.join(crate::consts::PROBE_YAML_PATH)).unwrap(),
        corrupt
    );

    fs::write(
        root.join(crate::consts::PROBE_YAML_PATH),
        "payload:\n  - DOMAIN,example.com\n",
    )
    .unwrap();
    let with_valid = build_candidate(&root, &cfg, 18917);
    let rule_val: Value = serde_saphyr::from_str(with_valid.rule_yaml()).unwrap();
    assert_eq!(
        rule_val["rules"],
        serde_json::json!(["RULE-SET,probe_proxy,ProbeProxy", "MATCH,DIRECT"])
    );
    assert_eq!(
        rule_val["rule-providers"]["probe_proxy"]["path"],
        "probe.yaml"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn managed_dns_value_outputs_custom_nameservers() {
    let dns = DnsConfig {
        default_dns: vec!["223.5.5.5".to_owned(), "[2402:4e00::]".to_owned()],
        polluted_dns: vec!["1.1.1.1".to_owned()],
        clash_ech_dns: vec!["https://dns.alidns.com/dns-query".to_owned()],
        direct_domains: vec!["GEOSITE,cn".to_owned()],
        polluted_domains: Vec::new(),
        outbound_priority: vague_rule::OutboundPriority::PreferIpv4,
    };
    let val = managed_dns_value(&dns);
    assert_eq!(val["enable"], serde_json::json!(true));
    assert_eq!(
        val["nameserver"],
        serde_json::json!(["223.5.5.5", "[2402:4e00::]"])
    );
    assert_eq!(
        val["proxy-server-nameserver"],
        serde_json::json!(["https://dns.alidns.com/dns-query"])
    );
}
