use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use super::*;
use crate::routing::{
    matcher::{EvalOutcome, MatchInput},
    parser::{RuleProviderType, RuleSetBehavior, RuleSetFormat},
    resolver::{DomainResolver, IpFamily, ResolveFuture},
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_ruleset_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct CountingResolver {
    calls: Arc<AtomicUsize>,
}

impl DomainResolver for CountingResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))]) })
    }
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

#[tokio::test]
async fn parses_yaml_and_text_across_all_behaviors_and_applies_no_resolve() {
    let yaml_domain = b"payload:\n  - '+.example.com'\n  - '.strict.org'\n  - 123\n";
    let parsed_domain =
        parse_ruleset_bytes(yaml_domain, RuleSetBehavior::Domain, RuleSetFormat::Yaml).unwrap();
    assert_eq!(parsed_domain.len(), 2);

    let text_ip = b"# comment\n'10.2.0.0/16'\n\"2001:db8::/32\"\ninvalid-ip\n";
    let parsed_ip =
        parse_ruleset_bytes(text_ip, RuleSetBehavior::IpCidr, RuleSetFormat::Text).unwrap();
    assert_eq!(parsed_ip.len(), 2);

    let text_classical =
        b"# head\nDOMAIN,exact.test\nIP-CIDR,10.2.0.0/16\nRULE-SET,Nested\nMATCH\n";
    let parsed_classical = parse_ruleset_bytes(
        text_classical,
        RuleSetBehavior::Classical,
        RuleSetFormat::Text,
    )
    .unwrap();
    assert_eq!(parsed_classical.len(), 2);

    let compiled_classical = compile_ruleset(&parsed_classical, None);
    assert_eq!(compiled_classical.len(), 2);

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let resolver = CountingResolver {
        calls: Arc::clone(&dns_calls),
    };
    let input = MatchInput {
        domain: Some("demo.local"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };

    // 外层强制 no-resolve 时，classical 内部未标注 no-resolve 的 IP 规则也必须跳过 DNS。
    let mut ctx_no_resolve = EvalContext::new(&input, Some(&resolver));
    assert_eq!(
        compiled_classical.matches(&mut ctx_no_resolve, true).await,
        EvalOutcome::NoMatch
    );
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);

    // 不带外层 no-resolve 时正常触发解析并命中 10.2.0.0/16。
    let mut ctx_resolve = EvalContext::new(&input, Some(&resolver));
    assert_eq!(
        compiled_classical.matches(&mut ctx_resolve, false).await,
        EvalOutcome::Matched
    );
    assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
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

#[tokio::test]
async fn classical_ruleset_propagates_unavailable_process_outcome() {
    let raw = b"PROCESS-NAME,bad.exe\nDOMAIN,hit.example\n";
    let parsed = parse_ruleset_bytes(raw, RuleSetBehavior::Classical, RuleSetFormat::Text).unwrap();
    let compiled = compile_ruleset(&parsed, None);

    let miss_domain_no_proc = MatchInput {
        domain: Some("other.example"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx_unavailable = EvalContext::new(&miss_domain_no_proc, None);
    assert_eq!(
        compiled.matches(&mut ctx_unavailable, false).await,
        EvalOutcome::Unavailable
    );

    let hit_domain_no_proc = MatchInput {
        domain: Some("hit.example"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx_hit = EvalContext::new(&hit_domain_no_proc, None);
    assert_eq!(
        compiled.matches(&mut ctx_hit, false).await,
        EvalOutcome::Matched
    );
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

#[tokio::test]
async fn ipcidr_ruleset_resolves_without_family_hint_for_single_family_sets() {
    struct HintRecordingResolver {
        hints: Arc<std::sync::Mutex<Vec<Option<IpFamily>>>>,
        ips: Vec<IpAddr>,
    }

    impl DomainResolver for HintRecordingResolver {
        fn resolve(&self, _domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture {
            self.hints.lock().unwrap().push(family_hint);
            let ips = self.ips.clone();
            Box::pin(async move { Ok(ips) })
        }
    }

    let hints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let v4_only = compile_ruleset(
        &parse_ruleset_bytes(b"10.2.0.0/16\n", RuleSetBehavior::IpCidr, RuleSetFormat::Text)
            .unwrap(),
        None,
    );
    let v6_only = compile_ruleset(
        &parse_ruleset_bytes(b"2001:db8::/32\n", RuleSetBehavior::IpCidr, RuleSetFormat::Text)
            .unwrap(),
        None,
    );
    let resolver = HintRecordingResolver {
        hints: Arc::clone(&hints),
        ips: vec![
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
            "2001:db8::1".parse().unwrap(),
        ],
    };
    let input = MatchInput {
        domain: Some("dual.example"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx_v4 = EvalContext::new(&input, Some(&resolver));
    assert_eq!(v4_only.matches(&mut ctx_v4, false).await, EvalOutcome::Matched);
    let mut ctx_v6 = EvalContext::new(&input, Some(&resolver));
    assert_eq!(v6_only.matches(&mut ctx_v6, false).await, EvalOutcome::Matched);
    assert_eq!(*hints.lock().unwrap(), vec![None, None]);
}
