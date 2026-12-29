use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::*;
use crate::routing::resolver::ResolveFuture;

struct CountingResolver {
    calls: Arc<AtomicUsize>,
    result_v4: Vec<IpAddr>,
    result_v6: Vec<IpAddr>,
}

impl DomainResolver for CountingResolver {
    fn resolve(&self, _domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut out = Vec::new();
        match family_hint {
            Some(IpFamily::V4) => out.extend(&self.result_v4),
            Some(IpFamily::V6) => out.extend(&self.result_v6),
            None => {
                out.extend(&self.result_v4);
                out.extend(&self.result_v6);
            }
        }
        Box::pin(async move { Ok(out) })
    }
}

#[test]
fn domain_trie_supports_all_clash_wildcard_and_suffix_forms() {
    let mut trie = DomainTrie::new();
    trie.insert_exact("exact.example.com");
    trie.insert_suffix("suffix.example.com");
    trie.insert_pattern("+.plus.example.com");
    trie.insert_pattern(".strict.example.com");
    trie.insert_pattern("*.star.example.com");
    trie.insert_pattern("a.*.mid.example.com");

    assert!(trie.matches("EXACT.example.com."));
    assert!(!trie.matches("sub.exact.example.com"));

    assert!(trie.matches("suffix.example.com"));
    assert!(trie.matches("a.b.suffix.example.com"));

    assert!(trie.matches("plus.example.com"));
    assert!(trie.matches("x.plus.example.com"));

    assert!(!trie.matches("strict.example.com"));
    assert!(trie.matches("sub.strict.example.com"));
    assert!(trie.matches("deep.sub.strict.example.com"));

    assert!(!trie.matches("star.example.com"));
    assert!(trie.matches("one.star.example.com"));
    assert!(!trie.matches("two.one.star.example.com"));

    assert!(trie.matches("a.anything.mid.example.com"));
    assert!(!trie.matches("b.anything.mid.example.com"));
    assert!(!trie.matches("a.x.y.mid.example.com"));
}

#[test]
fn ip_range_set_merges_adjacent_and_boundary_ranges() {
    let mut builder = IpRangeSetBuilder::new();
    builder.insert_net("192.168.0.0/25".parse().unwrap());
    builder.insert_net("192.168.0.128/25".parse().unwrap());
    builder.insert_net("192.168.0.64/26".parse().unwrap());
    builder.insert_net("0.0.0.0/32".parse().unwrap());
    builder.insert_net("255.255.255.255/32".parse().unwrap());
    builder.insert_net("::/128".parse().unwrap());
    builder.insert_net(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap(),
    );
    builder.insert_net("2001:db8::/32".parse().unwrap());

    let set = builder.finish();
    assert_eq!(set.len(), 8);
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 200))));
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))));
    assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))));
    assert!(set.contains("::".parse().unwrap()));
    assert!(set.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
    assert!(set.contains("2001:db8::abcd".parse().unwrap()));
    assert!(!set.contains("2001:db9::1".parse().unwrap()));
}

#[tokio::test]
async fn logic_short_circuit_avoids_dns_and_caches_within_single_eval() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = CountingResolver {
        calls: Arc::clone(&calls),
        result_v4: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        result_v6: Vec::new(),
    };

    let and_short = CompiledExpr::And(vec![
        CompiledExpr::Domain({
            let mut t = DomainTrie::new();
            t.insert_exact("other.com");
            t
        }),
        CompiledExpr::IpCidr {
            net: "10.0.0.0/8".parse().unwrap(),
            no_resolve: false,
        },
    ]);
    let input = MatchInput {
        domain: Some("example.com"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx = EvalContext::new(&input, Some(&resolver));
    assert!(!eval_expr(&and_short, &mut ctx).await);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 多次 IP-CIDR 查询在同一轮求值内应复用缓存。
    let repeated_ip = CompiledExpr::And(vec![
        CompiledExpr::IpCidr {
            net: "10.0.0.0/8".parse().unwrap(),
            no_resolve: false,
        },
        CompiledExpr::IpCidr {
            net: "10.0.0.1/32".parse().unwrap(),
            no_resolve: false,
        },
    ]);
    let mut ctx2 = EvalContext::new(&input, Some(&resolver));
    assert!(eval_expr(&repeated_ip, &mut ctx2).await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        ctx2.into_resolved_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
    );
}

#[tokio::test]
async fn matches_process_name_and_normalized_path_case_insensitively() {
    let geodata = GeoDataStore::new(PathBuf::new(), PathBuf::new());
    let rulesets = HashMap::new();

    let name_expr = compile_expr(
        &ParsedExpr::ProcessName("Curl.EXE".to_owned()),
        &geodata,
        &rulesets,
    )
    .unwrap();

    #[cfg(windows)]
    let (cfg_path, runtime_path) = (r"C:\Apps\Demo\app.exe", r"\\?\c:/apps\demo\.\APP.EXE");
    #[cfg(not(windows))]
    let (cfg_path, runtime_path) = ("/opt/Apps/app", "/opt/apps/./APP");

    let path_expr = compile_expr(
        &ParsedExpr::ProcessPath(cfg_path.to_owned()),
        &geodata,
        &rulesets,
    )
    .unwrap();

    let input = MatchInput {
        domain: None,
        dst_ip: None,
        ip_family_hint: None,
        process_name: Some("curl.exe"),
        process_path: Some(runtime_path),
    };
    let mut ctx = EvalContext::new(&input, None);
    assert!(eval_expr(&name_expr, &mut ctx).await);
    assert!(eval_expr(&path_expr, &mut ctx).await);
}

#[tokio::test]
async fn propagates_unavailable_process_info_through_logic_combinators() {
    let geodata = GeoDataStore::new(PathBuf::new(), PathBuf::new());
    let rulesets = HashMap::new();

    let proc_name = compile_expr(
        &ParsedExpr::ProcessName("bad.exe".to_owned()),
        &geodata,
        &rulesets,
    )
    .unwrap();
    let not_proc_name = CompiledExpr::Not(Box::new(proc_name.clone()));

    let missing_proc = MatchInput {
        domain: Some("a.com"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx_missing = EvalContext::new(&missing_proc, None);
    assert_eq!(
        eval_expr_outcome(&proc_name, &mut ctx_missing).await,
        EvalOutcome::Unavailable
    );
    assert_eq!(
        eval_expr_outcome(&not_proc_name, &mut ctx_missing).await,
        EvalOutcome::Unavailable
    );
    assert!(!eval_expr(&not_proc_name, &mut ctx_missing).await);

    let other_proc = MatchInput {
        domain: Some("a.com"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: Some("other.exe"),
        process_path: None,
    };
    let mut ctx_other = EvalContext::new(&other_proc, None);
    assert_eq!(
        eval_expr_outcome(&not_proc_name, &mut ctx_other).await,
        EvalOutcome::Matched
    );

    let domain_a =
        compile_expr(&ParsedExpr::Domain("a.com".to_owned()), &geodata, &rulesets).unwrap();
    let domain_other = compile_expr(
        &ParsedExpr::Domain("other.com".to_owned()),
        &geodata,
        &rulesets,
    )
    .unwrap();

    // AND(DOMAIN(a.com), NOT(PROCESS-NAME)) 在域名命中但进程缺失时返回 Unavailable。
    let and_hit_domain = CompiledExpr::And(vec![domain_a.clone(), not_proc_name.clone()]);
    assert_eq!(
        eval_expr_outcome(&and_hit_domain, &mut ctx_missing).await,
        EvalOutcome::Unavailable
    );
    assert!(!eval_expr(&and_hit_domain, &mut ctx_missing).await);

    // AND(DOMAIN(other.com), NOT(PROCESS-NAME)) 因域名未命中短路返回 NoMatch。
    let and_miss_domain = CompiledExpr::And(vec![domain_other.clone(), not_proc_name.clone()]);
    assert_eq!(
        eval_expr_outcome(&and_miss_domain, &mut ctx_missing).await,
        EvalOutcome::NoMatch
    );

    // OR(NOT(PROCESS-NAME), DOMAIN(a.com)) 在另一分支命中时返回 Matched。
    let or_with_match = CompiledExpr::Or(vec![not_proc_name.clone(), domain_a]);
    assert_eq!(
        eval_expr_outcome(&or_with_match, &mut ctx_missing).await,
        EvalOutcome::Matched
    );

    // NOT(OR(PROCESS-NAME, DOMAIN(other.com))) 在两分支分别为 Unavailable 与 NoMatch 时返回 Unavailable。
    let not_or_missing =
        CompiledExpr::Not(Box::new(CompiledExpr::Or(vec![proc_name, domain_other])));
    assert_eq!(
        eval_expr_outcome(&not_or_missing, &mut ctx_missing).await,
        EvalOutcome::Unavailable
    );

    // NOT(PROCESS-PATH) 在路径缺失时全平台统一传播 Unavailable。
    #[cfg(windows)]
    let (target_path, same_name, diff_name) = (r"C:\Apps\target.exe", "target.exe", "other.exe");
    #[cfg(not(windows))]
    let (target_path, same_name, diff_name) = ("/opt/apps/target", "target", "other");

    let not_proc_path = CompiledExpr::Not(Box::new(
        compile_expr(
            &ParsedExpr::ProcessPath(target_path.to_owned()),
            &geodata,
            &rulesets,
        )
        .unwrap(),
    ));
    let mut ctx_no_path = EvalContext::new(&missing_proc, None);
    assert_eq!(
        eval_expr_outcome(&not_proc_path, &mut ctx_no_path).await,
        EvalOutcome::Unavailable
    );

    let same_name_no_path = MatchInput {
        domain: None,
        dst_ip: None,
        ip_family_hint: None,
        process_name: Some(same_name),
        process_path: None,
    };
    let mut ctx_same_name = EvalContext::new(&same_name_no_path, None);
    assert_eq!(
        eval_expr_outcome(&not_proc_path, &mut ctx_same_name).await,
        EvalOutcome::Unavailable
    );

    let diff_name_no_path = MatchInput {
        domain: None,
        dst_ip: None,
        ip_family_hint: None,
        process_name: Some(diff_name),
        process_path: None,
    };
    let mut ctx_diff_name = EvalContext::new(&diff_name_no_path, None);
    assert_eq!(
        eval_expr_outcome(&not_proc_path, &mut ctx_diff_name).await,
        EvalOutcome::Unavailable
    );
}

#[tokio::test]
async fn ip_cidr_and_ip_cidr6_resolve_without_family_restriction() {
    struct HintRecordingResolver {
        calls: Arc<AtomicUsize>,
        hints: Arc<std::sync::Mutex<Vec<Option<IpFamily>>>>,
        result_v4: Vec<IpAddr>,
        result_v6: Vec<IpAddr>,
    }

    impl DomainResolver for HintRecordingResolver {
        fn resolve(&self, _domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.hints.lock().unwrap().push(family_hint);
            let mut out = self.result_v4.clone();
            out.extend(&self.result_v6);
            Box::pin(async move { Ok(out) })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let hints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let resolver = HintRecordingResolver {
        calls: Arc::clone(&calls),
        hints: Arc::clone(&hints),
        result_v4: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        result_v6: vec!["2001:db8::1".parse().unwrap()],
    };
    let geodata = GeoDataStore::new(PathBuf::new(), PathBuf::new());
    let rulesets = HashMap::new();
    let v4_via_cidr6 = compile_expr(
        &ParsedExpr::IpCidr6 {
            net: "10.0.0.0/8".parse().unwrap(),
            no_resolve: false,
        },
        &geodata,
        &rulesets,
    )
    .unwrap();
    let v6_via_cidr = compile_expr(
        &ParsedExpr::IpCidr {
            net: "2001:db8::/32".parse().unwrap(),
            no_resolve: false,
        },
        &geodata,
        &rulesets,
    )
    .unwrap();
    let expr = CompiledExpr::And(vec![v4_via_cidr6, v6_via_cidr]);
    let input = MatchInput {
        domain: Some("dual.example"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
    };
    let mut ctx = EvalContext::new(&input, Some(&resolver));
    assert!(eval_expr(&expr, &mut ctx).await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(*hints.lock().unwrap(), vec![None]);
    assert_eq!(
        ctx.into_resolved_ips(),
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "2001:db8::1".parse().unwrap(),
        ]
    );
}
