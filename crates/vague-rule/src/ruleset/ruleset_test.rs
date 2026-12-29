use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use super::*;
use crate::parser::{RuleProviderType, RuleSetBehavior, RuleSetFormat};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_rule_ruleset_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn resolves_file_and_http_paths_and_blocks_http_traversal() {
    let ruleset_dir = PathBuf::from("data/ruleset");

    let file_rel = ParsedRuleProvider {
        name: "Local".to_owned(),
        provider_type: RuleProviderType::File,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Yaml,
        path: Some("./custom/local.yaml".to_owned()),
        url: None,
        interval: 0,
    };
    assert_eq!(
        resolve_provider_path(&ruleset_dir, &file_rel).unwrap(),
        ruleset_dir.join("custom").join("local.yaml")
    );

    let file_abs_raw = if cfg!(windows) {
        r"C:\rules\abs.yaml"
    } else {
        "/etc/rules/abs.yaml"
    };
    let file_abs = ParsedRuleProvider {
        path: Some(file_abs_raw.to_owned()),
        ..file_rel.clone()
    };
    assert_eq!(
        resolve_provider_path(&ruleset_dir, &file_abs).unwrap(),
        PathBuf::from(file_abs_raw)
    );

    let http_rel = ParsedRuleProvider {
        name: "Remote".to_owned(),
        provider_type: RuleProviderType::Http,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Text,
        path: Some("./RuleSet/vito/proxy.list".to_owned()),
        url: Some("https://example.com/proxy.list".to_owned()),
        interval: 60,
    };
    assert_eq!(
        resolve_provider_path(&ruleset_dir, &http_rel).unwrap(),
        ruleset_dir.join("RuleSet").join("vito").join("proxy.list")
    );

    let http_traversal = ParsedRuleProvider {
        path: Some("../escape.list".to_owned()),
        ..http_rel.clone()
    };
    assert!(resolve_provider_path(&ruleset_dir, &http_traversal).is_err());

    let http_abs = ParsedRuleProvider {
        path: Some(file_abs_raw.to_owned()),
        ..http_rel.clone()
    };
    assert!(resolve_provider_path(&ruleset_dir, &http_abs).is_err());

    let http_default = ParsedRuleProvider {
        path: None,
        ..http_rel
    };
    let p1 = resolve_provider_path(&ruleset_dir, &http_default).unwrap();
    let p2 = resolve_provider_path(&ruleset_dir, &http_default).unwrap();
    assert_eq!(p1, p2);
    assert!(p1.starts_with(&ruleset_dir));
    assert_eq!(p1.extension().and_then(|e| e.to_str()), Some("txt"));
}

#[test]
fn parses_yaml_and_text_across_all_behaviors_with_warnings() {
    let mut warnings = Vec::new();
    let yaml_domain = b"payload:\n  - '+.example.com'\n  - '.strict.org'\n  - 123\n";
    let parsed_domain = parse_ruleset_bytes_with_warnings(
        yaml_domain,
        RuleSetBehavior::Domain,
        RuleSetFormat::Yaml,
        &mut |args| warnings.push(args.to_string()),
    )
    .unwrap();
    assert_eq!(parsed_domain.len(), 2);
    assert_eq!(warnings.len(), 1);

    let mut ip_warnings = Vec::new();
    let text_ip = b"# comment\n'10.2.0.0/16'\n\"2001:db8::/32\"\ninvalid-ip\n";
    let parsed_ip = parse_ruleset_bytes_with_warnings(
        text_ip,
        RuleSetBehavior::IpCidr,
        RuleSetFormat::Text,
        &mut |args| ip_warnings.push(args.to_string()),
    )
    .unwrap();
    assert_eq!(parsed_ip.len(), 2);
    assert_eq!(ip_warnings.len(), 1);

    let text_classical =
        b"# head\nDOMAIN,exact.test\nIP-CIDR,10.2.0.0/16\nRULE-SET,Nested\nMATCH\n";
    let parsed_classical = parse_ruleset_bytes(
        text_classical,
        RuleSetBehavior::Classical,
        RuleSetFormat::Text,
    )
    .unwrap();
    assert_eq!(parsed_classical.len(), 2);
    assert!(!parsed_classical.uses_geodata());

    let geo_classical = parse_ruleset_bytes(
        b"GEOSITE,cn\n",
        RuleSetBehavior::Classical,
        RuleSetFormat::Text,
    )
    .unwrap();
    assert!(geo_classical.uses_geodata());
}

#[test]
fn loads_local_ruleset_and_returns_error_on_missing_or_invalid_file() {
    let dir = temp_dir("local_read");
    let valid_provider = ParsedRuleProvider {
        name: "Local".to_owned(),
        provider_type: RuleProviderType::File,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Text,
        path: Some("local.txt".to_owned()),
        url: None,
        interval: 0,
    };
    let missing_provider = ParsedRuleProvider {
        name: "Missing".to_owned(),
        path: Some("missing.txt".to_owned()),
        ..valid_provider.clone()
    };
    let invalid_yaml_provider = ParsedRuleProvider {
        name: "InvalidYaml".to_owned(),
        format: RuleSetFormat::Yaml,
        path: Some("invalid.yaml".to_owned()),
        ..valid_provider.clone()
    };

    fs::write(dir.join("local.txt"), b"ok.example\n").unwrap();
    fs::write(dir.join("invalid.yaml"), b"payload: not-a-list\n").unwrap();

    assert_eq!(load_local_ruleset(&dir, &valid_provider).unwrap().len(), 1);
    assert_eq!(read_local_ruleset(&dir, &valid_provider).unwrap().len(), 1);

    assert!(load_local_ruleset(&dir, &missing_provider).is_none());
    assert!(read_local_ruleset(&dir, &missing_provider).is_err());

    assert!(load_local_ruleset(&dir, &invalid_yaml_provider).is_none());
    assert!(read_local_ruleset(&dir, &invalid_yaml_provider).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn normalizes_lexical_paths_and_reads_parent_probe_ruleset_without_ruleset_dir() {
    assert_eq!(
        normalize_lexical_path(PathBuf::from("./data/ruleset/../probe.yaml")),
        PathBuf::from("data").join("probe.yaml")
    );
    assert_eq!(
        normalize_lexical_path(PathBuf::from("a/b/../../c/./d.yaml")),
        PathBuf::from("c").join("d.yaml")
    );
    assert_eq!(
        normalize_lexical_path(PathBuf::from("../probe.yaml")),
        PathBuf::from("..").join("probe.yaml")
    );
    let rooted = if cfg!(windows) {
        r"C:\data\ruleset\..\probe.yaml"
    } else {
        "/data/ruleset/../probe.yaml"
    };
    let expected_rooted = if cfg!(windows) {
        r"C:\data\probe.yaml"
    } else {
        "/data/probe.yaml"
    };
    assert_eq!(
        normalize_lexical_path(PathBuf::from(rooted)),
        PathBuf::from(expected_rooted)
    );

    let data_dir = temp_dir("parent_probe");
    let ruleset_dir = data_dir.join("ruleset");
    let _ = fs::remove_dir_all(&ruleset_dir);
    assert!(!ruleset_dir.exists());

    fs::write(
        data_dir.join("probe.yaml"),
        b"payload:\n  - DOMAIN,example.com\n",
    )
    .unwrap();

    let probe_provider = ParsedRuleProvider {
        name: "probe_proxy".to_owned(),
        provider_type: RuleProviderType::File,
        behavior: RuleSetBehavior::Classical,
        format: RuleSetFormat::Yaml,
        path: Some("../probe.yaml".to_owned()),
        url: None,
        interval: 0,
    };
    assert_eq!(
        resolve_provider_path(&ruleset_dir, &probe_provider).unwrap(),
        normalize_lexical_path(data_dir.join("probe.yaml"))
    );
    let parsed = load_local_ruleset(&ruleset_dir, &probe_provider).unwrap();
    assert_eq!(parsed.len(), 1);

    let http_parent = ParsedRuleProvider {
        provider_type: RuleProviderType::Http,
        url: Some("https://example.com/probe.yaml".to_owned()),
        ..probe_provider
    };
    assert!(resolve_provider_path(&ruleset_dir, &http_parent).is_err());

    let _ = fs::remove_dir_all(&data_dir);
}
