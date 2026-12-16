use std::{fs, net::IpAddr, path::PathBuf, sync::Arc};

use super::*;
use crate::routing::engine::test_support::{
    base_request, encode_domain, encode_geoip, encode_geosite, push_bytes, sample_v4_ip,
    temp_data_dir, write_test_geodata,
};
use crate::routing::{InboundKind, ReloadTarget, RouteRequest, RoutingMode, RoutingPaths, TunExclusions};

#[tokio::test]
async fn reload_ruleset_incrementally_updates_and_preserves_unchanged() {
    let dir = temp_data_dir("reload_ruleset");
    let paths = RoutingPaths::from_data_dir(&dir);
    write_test_geodata(&paths);
    fs::write(paths.ruleset_dir.join("a.list"), b"a.example\n").unwrap();
    fs::write(
        &paths.rule_yaml,
        "rule-providers:\n  SetA:\n    type: file\n    behavior: domain\n    format: text\n    path: a.list\n  DynamicSet:\n    type: http\n    behavior: classical\n    format: text\n    path: dynamic.list\n    url: https://example.com/dynamic.list\n    interval: 0\nrules:\n  - RULE-SET,SetA,ProxyA\n  - RULE-SET,DynamicSet,ProxyDyn\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    let ptr_before = Arc::clone(&engine.inner.routing.load().rulesets["SetA"].compiled);
    let rule_before = Arc::clone(&engine.inner.routing.load().compiled_rules[0]);

    fs::write(paths.ruleset_dir.join("dynamic.list"), b"GEOSITE,cn\n").unwrap();
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["DynamicSet".to_owned()])).unwrap());

    let after = engine.inner.routing.load();
    assert!(Arc::ptr_eq(&ptr_before, &after.rulesets["SetA"].compiled));
    assert!(Arc::ptr_eq(&rule_before, &after.compiled_rules[0]));
    assert_eq!(engine.rules_snapshot()[1].size, 1);

    fs::write(paths.ruleset_dir.join("dynamic.list"), [0xff, 0xfe]).unwrap();
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["DynamicSet".to_owned()])).is_err());
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["Unknown".to_owned()])).is_err());
    assert_eq!(engine.rules_snapshot()[1].size, 1);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_invalidates_geodata_and_reloads_updated_groups() {
    let dir = temp_data_dir("geodata_reload");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - GEOSITE,google,ProxyGoogle\n  - GEOIP,CN,DIRECT\n  - MATCH,Fallback\n",
    )
    .unwrap();

    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    let before = engine
        .route(&RouteRequest {
            domain: Some("www.google.com".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(before.outbound, "Fallback");

    write_test_geodata(&paths);
    assert!(engine.reload(ReloadTarget::All).unwrap());

    let after_gs = engine
        .route(&RouteRequest {
            domain: Some("www.google.com".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(after_gs.outbound, "ProxyGoogle");
    let after_gip = engine
        .route(&RouteRequest {
            dst_ip: Some(sample_v4_ip(223, 5, 5, 1)),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(after_gip.outbound, "DIRECT");
    let _ = fs::remove_dir_all(&dir);
}

fn setup_multi_geodata_engine(tag: &str) -> (PathBuf, RoutingPaths, RoutingEngine) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    let mut gs_v1 = Vec::new();
    for (code, dom) in [("CN", "cn.example"), ("GOOGLE", "google.com"), ("JP", "jp.example")] {
        push_bytes(&mut gs_v1, 1, &encode_geosite(code, vec![encode_domain(2, dom)]));
    }
    fs::write(&paths.geosite_dat, gs_v1).unwrap();
    let mut gip_v1 = Vec::new();
    push_bytes(&mut gip_v1, 1, &encode_geoip("CN", &[([223, 5, 5, 0], 24)]));
    push_bytes(&mut gip_v1, 1, &encode_geoip("US", &[([8, 8, 8, 0], 24)]));
    fs::write(&paths.geoip_dat, gip_v1).unwrap();

    fs::write(paths.ruleset_dir.join("other_geo.list"), b"GEOSITE,jp\n").unwrap();
    fs::write(paths.ruleset_dir.join("dynamic.list"), b"GEOSITE,cn\nGEOIP,CN\n").unwrap();
    fs::write(
        &paths.rule_yaml,
        "rule-providers:\n  OtherGeoSet:\n    type: file\n    behavior: classical\n    format: text\n    path: other_geo.list\n  DynamicSet:\n    type: http\n    behavior: classical\n    format: text\n    path: dynamic.list\n    url: https://example.com/dynamic.list\n    interval: 0\nrules:\n  - GEOSITE,google,ProxyGoogle\n  - GEOIP,US,ProxyUs\n  - RULE-SET,OtherGeoSet,ProxyOtherGeo\n  - RULE-SET,DynamicSet,ProxyDyn\n  - MATCH,Fallback\n",
    )
    .unwrap();
    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    (dir, paths, engine)
}

#[tokio::test]
async fn reload_ruleset_reloads_all_other_geodata_groups_when_geodata_changes() {
    let (dir, paths, engine) = setup_multi_geodata_engine("reload_ruleset_geodata_all");
    let mut gs_v2 = Vec::new();
    for (code, doms) in [
        ("CN", vec!["cn.example", "cn-v2.example"]),
        ("GOOGLE", vec!["google.com", "youtube.com"]),
        ("JP", vec!["jp.example", "jp-v2.example"]),
    ] {
        push_bytes(&mut gs_v2, 1, &encode_geosite(code, doms.into_iter().map(|d| encode_domain(2, d)).collect()));
    }
    fs::write(&paths.geosite_dat, gs_v2).unwrap();
    let mut gip_v2 = Vec::new();
    push_bytes(&mut gip_v2, 1, &encode_geoip("CN", &[([223, 5, 5, 0], 24), ([114, 114, 114, 0], 24)]));
    push_bytes(&mut gip_v2, 1, &encode_geoip("US", &[([8, 8, 8, 0], 24), ([8, 8, 4, 0], 24)]));
    fs::write(&paths.geoip_dat, gip_v2).unwrap();
    fs::write(paths.ruleset_dir.join("dynamic.list"), b"GEOSITE,cn\nGEOIP,CN\nDOMAIN,dyn-v2.example\n").unwrap();

    assert!(engine.reload(ReloadTarget::RuleSet(vec!["DynamicSet".to_owned()])).unwrap());
    assert_eq!(engine.rules_snapshot()[0].size, 2);
    assert_eq!(engine.rules_snapshot()[1].size, 2);
    for (dom, out) in [("www.youtube.com", "ProxyGoogle"), ("sub.jp-v2.example", "ProxyOtherGeo"), ("dyn-v2.example", "ProxyDyn")] {
        let d = engine.route(&RouteRequest { domain: Some(dom.to_owned()), ..base_request(InboundKind::Http) }).await;
        assert_eq!(d.outbound, out);
    }
    let ip_hit = engine.route(&RouteRequest { dst_ip: Some(IpAddr::V4(sample_v4_ip(114, 114, 114, 114).to_string().parse().unwrap())), ..base_request(InboundKind::Http) }).await;
    assert_eq!(ip_hit.outbound, "ProxyDyn");
    let _ = fs::remove_dir_all(&dir);
}

fn setup_batch_engine(tag: &str) -> (PathBuf, RoutingPaths, RoutingEngine) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    write_test_geodata(&paths);
    for (f, c) in [("a.list", "a-v1.example\n"), ("b.list", "b-v1.example\n"), ("geo.list", "GEOSITE,cn\n"), ("keep.list", "keep.example\n")] {
        fs::write(paths.ruleset_dir.join(f), c).unwrap();
    }
    fs::write(
        &paths.rule_yaml,
        "rule-providers:\n  SetA:\n    type: file\n    behavior: domain\n    format: text\n    path: a.list\n  SetB:\n    type: file\n    behavior: domain\n    format: text\n    path: b.list\n  GeoSet:\n    type: file\n    behavior: classical\n    format: text\n    path: geo.list\n  KeepSet:\n    type: file\n    behavior: domain\n    format: text\n    path: keep.list\nrules:\n  - GEOSITE,google,ProxyGoogle\n  - RULE-SET,SetA,ProxyA\n  - AND,((RULE-SET,SetB),(NOT,((DOMAIN,ignored.example)))),ProxyB\n  - RULE-SET,GeoSet,ProxyGeo\n  - RULE-SET,KeepSet,ProxyKeep\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    (dir, paths, engine)
}

#[tokio::test]
async fn batch_reload_rulesets_deduplicates_rolls_back_and_reloads_geodata() {
    let (dir, paths, engine) = setup_batch_engine("batch_reload");
    assert!(!engine.reload(ReloadTarget::RuleSet(Vec::new())).unwrap());
    let keep_before = Arc::clone(&engine.inner.routing.load().compiled_rules[4]);

    fs::write(paths.ruleset_dir.join("a.list"), b"a-v1.example\na-v2.example\n").unwrap();
    fs::write(paths.ruleset_dir.join("b.list"), b"b-v1.example\nb-v2.example\n").unwrap();
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["SetA".into(), "SetB".into(), "SetA".into()])).unwrap());
    assert!(Arc::ptr_eq(&keep_before, &engine.inner.routing.load().compiled_rules[4]));

    fs::write(paths.ruleset_dir.join("a.list"), b"a-v3.example\n").unwrap();
    fs::write(paths.ruleset_dir.join("b.list"), [0xff, 0xfe]).unwrap();
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["SetA".into(), "SetB".into()])).is_err());
    assert_eq!(engine.route(&RouteRequest { domain: Some("a-v2.example".into()), ..base_request(InboundKind::Http) }).await.outbound, "ProxyA");

    fs::write(paths.ruleset_dir.join("b.list"), b"b-v3.example\n").unwrap();
    let mut gs_v2 = Vec::new();
    push_bytes(&mut gs_v2, 1, &encode_geosite("GOOGLE", vec![encode_domain(2, "google.com"), encode_domain(2, "youtube.com")]));
    push_bytes(&mut gs_v2, 1, &encode_geosite("CN", vec![encode_domain(2, "cn.example"), encode_domain(2, "cn-batch.example")]));
    fs::write(&paths.geosite_dat, gs_v2).unwrap();
    assert!(engine.reload(ReloadTarget::RuleSet(vec!["SetB".into(), "GeoSet".into()])).unwrap());
    assert_eq!(engine.route(&RouteRequest { domain: Some("sub.cn-batch.example".into()), ..base_request(InboundKind::Http) }).await.outbound, "ProxyGeo");
    assert_eq!(engine.route(&RouteRequest { domain: Some("www.youtube.com".into()), ..base_request(InboundKind::Http) }).await.outbound, "ProxyGoogle");
    let _ = fs::remove_dir_all(&dir);
}
