use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::routing::matcher::MatchInput;

fn temp_auto_skip_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_skip_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir.join("skip-probe-auto.yaml")
}

#[test]
fn skip_matcher_matches_routing_rules_for_domains_ips_and_process() {
    let entries = vec![
        "DOMAIN,exact.example".to_owned(),
        "DOMAIN-SUFFIX,baidu.com".to_owned(),
        "DOMAIN-KEYWORD,internal".to_owned(),
        "IP-CIDR,10.20.0.0/16".to_owned(),
        "IP-CIDR6,2001:db8::/32".to_owned(),
        "AND,((DOMAIN-SUFFIX,dev.local),(PROCESS-NAME,curl.exe))".to_owned(),
    ];
    let matcher = SkipMatcher::from_entries(&entries);

    assert!(matcher.matches(&ProbeTarget::Domain("EXACT.EXAMPLE".to_owned())));
    assert!(!matcher.matches(&ProbeTarget::Domain("sub.exact.example".to_owned())));
    assert!(matcher.matches(&ProbeTarget::Domain("baidu.com".to_owned())));
    assert!(matcher.matches(&ProbeTarget::Domain("www.baidu.com".to_owned())));
    assert!(matcher.matches(&ProbeTarget::Domain("api.internal.corp".to_owned())));
    assert!(!matcher.matches(&ProbeTarget::Domain("other.example".to_owned())));

    let mapped_v6: IpAddr = "::ffff:10.20.3.4".parse().unwrap();
    assert!(matcher.matches(&ProbeTarget::Ip(mapped_v6)));
    assert!(!matcher.matches(&ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(10, 21, 3, 4)))));
    assert!(matcher.matches(&ProbeTarget::Ip(IpAddr::V6(
        "2001:db8::42".parse::<Ipv6Addr>().unwrap()
    ))));

    let proc_hit = MatchInput {
        domain: Some("api.dev.local"),
        dst_ip: None,
        ip_family_hint: None,
        process_name: Some("curl.exe"),
        process_path: None,
    };
    let proc_miss = MatchInput {
        process_name: Some("wget.exe"),
        ..proc_hit.clone()
    };
    assert!(matcher.matches_input(&proc_hit));
    assert!(!matcher.matches_input(&proc_miss));
}

#[test]
fn skip_matcher_from_entries_accepts_geodata_rules_without_external_store() {
    let entries = vec![
        "GEOSITE,cn".to_owned(),
        "GEOIP,cn".to_owned(),
        "DOMAIN-SUFFIX,baidu.com".to_owned(),
    ];
    let matcher = SkipMatcher::from_entries(&entries);

    assert!(matcher.matches(&ProbeTarget::Domain("www.baidu.com".to_owned())));
    assert!(!matcher.matches(&ProbeTarget::Domain("example.com".to_owned())));
    assert!(!matcher.matches(&ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)))));
}

#[test]
fn auto_skip_store_handles_missing_and_corrupt_files() {
    let missing = temp_auto_skip_path("missing");
    let store = AutoSkipStore::load(missing.clone(), 7);
    assert!(!store.contains(&ProbeTarget::Domain("a.example".to_owned())));
    let _ = fs::remove_dir_all(missing.parent().unwrap());

    let corrupt = temp_auto_skip_path("corrupt");
    fs::write(&corrupt, "targets: [invalid").unwrap();
    let store = AutoSkipStore::load(corrupt.clone(), 7);
    assert!(!store.contains(&ProbeTarget::Domain("a.example".to_owned())));
    let _ = fs::remove_dir_all(corrupt.parent().unwrap());
}

#[test]
fn auto_skip_store_roundtrip_and_concurrent_persist() {
    let path = temp_auto_skip_path("roundtrip");
    let store = Arc::new(AutoSkipStore::load(path.clone(), 7));
    assert!(store.insert(ProbeTarget::Domain("Example.COM.".to_owned())));
    assert!(!store.insert(ProbeTarget::Domain("example.com".to_owned())));
    let mapped_v6: IpAddr = "::ffff:198.51.100.5".parse().unwrap();
    assert!(store.insert(ProbeTarget::Ip(mapped_v6)));

    let handles: Vec<_> = (0..8)
        .map(|idx| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                store.insert(ProbeTarget::Domain(format!("host-{idx}.test")));
                store.persist_async();
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    store.persist_current().unwrap();

    let reloaded = AutoSkipStore::load(path.clone(), 7);
    assert!(reloaded.contains(&ProbeTarget::Domain("example.com".to_owned())));
    assert!(reloaded.contains(&ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))));
    for idx in 0..8 {
        assert!(reloaded.contains(&ProbeTarget::Domain(format!("host-{idx}.test"))));
    }
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn auto_skip_store_prunes_expired_entries_and_updates_ttl() {
    let path = temp_auto_skip_path("ttl_prune");
    let now = now_unix_secs();
    let old_ts = now.saturating_sub(10 * SECS_PER_DAY);
    let fresh_ts = now.saturating_sub(SECS_PER_DAY);
    fs::write(
        &path,
        format!(
            "targets:\n  - target: expired.example\n    skipped_at: {old_ts}\n  - target: fresh.example\n    skipped_at: {fresh_ts}\n"
        ),
    )
    .unwrap();

    let store = AutoSkipStore::load(path.clone(), 7);
    assert!(store.contains(&ProbeTarget::Domain("fresh.example".to_owned())));
    assert!(!store.contains(&ProbeTarget::Domain("expired.example".to_owned())));

    store.persist_current().unwrap();
    let persisted = fs::read_to_string(&path).unwrap();
    assert!(persisted.contains("skipped_at"));
    assert!(!persisted.contains("expired.example"));

    // 调小 TTL 触发立即清理
    let two_days_old = now.saturating_sub(2 * SECS_PER_DAY);
    fs::write(
        &path,
        format!(
            "targets:\n  - target: two-days.example\n    skipped_at: {two_days_old}\n  - target: now.example\n    skipped_at: {now}\n"
        ),
    )
    .unwrap();
    let store2 = AutoSkipStore::load(path.clone(), 7);
    assert!(store2.set_ttl_days(1));
    assert!(!store2.contains(&ProbeTarget::Domain("two-days.example".to_owned())));
    assert!(store2.contains(&ProbeTarget::Domain("now.example".to_owned())));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}
