use std::{
    fs,
    net::IpAddr,
    path::PathBuf,
    sync::Arc,
};

use crate::routing::engine::test_support::{
    base_request, encode_domain, encode_geoip, encode_geosite, push_bytes, sample_v4_ip,
    temp_data_dir, write_test_geodata,
};
use crate::routing::{
    InboundKind, MatchSource, ReloadTarget, RouteRequest, RoutingEngine, RoutingMode, RoutingPaths,
    TunExclusions,
};

#[tokio::test]
async fn independent_geodata_refresh_recompiles_only_affected_top_level_rules() {
    let dir = temp_data_dir("geodata_independent");
    let paths = RoutingPaths::from_data_dir(&dir);
    write_test_geodata(&paths);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - DOMAIN,static.example,ProxyStatic\n  - GEOSITE,google,ProxyGoogle\n  - GEOIP,CN,ProxyCn\n  - MATCH,Fallback\n",
    )
    .unwrap();

    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    assert!(!engine.reload(ReloadTarget::GeoData { force: false }).unwrap());

    let static_before = Arc::clone(&engine.inner.routing.load().compiled_rules[0]);
    let geoip_before = Arc::clone(&engine.inner.routing.load().compiled_rules[2]);

    let mut gs_v2 = Vec::new();
    push_bytes(
        &mut gs_v2,
        1,
        &encode_geosite("GOOGLE", vec![encode_domain(2, "google.com"), encode_domain(2, "youtube.com")]),
    );
    fs::write(&paths.geosite_dat, gs_v2).unwrap();
    assert!(engine.reload(ReloadTarget::GeoData { force: false }).unwrap());
    assert!(!engine.reload(ReloadTarget::GeoData { force: false }).unwrap());

    let after_gs = engine.inner.routing.load();
    assert!(Arc::ptr_eq(&static_before, &after_gs.compiled_rules[0]));
    assert!(Arc::ptr_eq(&geoip_before, &after_gs.compiled_rules[2]));
    assert_eq!(engine.rules_snapshot()[1].size, 2);

    let mut gip_v2 = Vec::new();
    push_bytes(
        &mut gip_v2,
        1,
        &encode_geoip("CN", &[([223, 5, 5, 0], 24), ([114, 114, 114, 0], 24)]),
    );
    fs::write(&paths.geoip_dat, gip_v2).unwrap();
    assert!(engine.reload(ReloadTarget::GeoData { force: true }).unwrap());
    assert!(Arc::ptr_eq(&static_before, &engine.inner.routing.load().compiled_rules[0]));
    assert_eq!(engine.rules_snapshot()[2].size, 2);

    let hit_114 = engine
        .route(&RouteRequest {
            dst_ip: Some(sample_v4_ip(114, 114, 114, 114)),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(hit_114.outbound, "ProxyCn");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn corrupted_geodata_update_preserves_active_routing_snapshot() {
    let dir = temp_data_dir("geodata_preserve_engine");
    let paths = RoutingPaths::from_data_dir(&dir);
    write_test_geodata(&paths);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - GEOSITE,google,ProxyGoogle\n  - GEOIP,CN,ProxyCn\n  - MATCH,Fallback\n",
    )
    .unwrap();

    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);
    fs::write(&paths.geosite_dat, [0xff, 0xff, 0x01, 0x02]).unwrap();
    fs::write(&paths.geoip_dat, [0xff, 0xff, 0x03, 0x04]).unwrap();
    assert!(!engine.reload(ReloadTarget::GeoData { force: false }).unwrap());
    assert!(!engine.reload(ReloadTarget::GeoData { force: true }).unwrap());

    let gs = engine
        .route(&RouteRequest {
            domain: Some("www.google.com".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(gs.outbound, "ProxyGoogle");
    let gi = engine
        .route(&RouteRequest {
            dst_ip: Some(sample_v4_ip(223, 5, 5, 5)),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(gi.outbound, "ProxyCn");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn compile_and_reload_fall_back_on_missing_and_reject_invalid_yaml() {
    let dir = temp_data_dir("reload_fallback");
    let paths = RoutingPaths::from_data_dir(&dir);
    let engine = RoutingEngine::new(paths.clone(), RoutingMode::Rule, TunExclusions::default(), None);

    let fb = engine
        .route(&RouteRequest {
            domain: Some("any.example".to_owned()),
            ..base_request(InboundKind::Http)
        })
        .await;
    assert_eq!(fb.source, MatchSource::Fallback);

    #[cfg(windows)]
    let proc_path = r"C:\Apps\Special\helper-tool.exe";
    #[cfg(not(windows))]
    let proc_path = "/opt/special/helper-tool";
    fs::write(
        &paths.rule_yaml,
        format!("rules:\n  - DOMAIN,reloaded.example,ProxyNew\n  - PROCESS-PATH,{proc_path},ProxyProc\n"),
    )
    .unwrap();
    assert!(engine.reload(ReloadTarget::All).unwrap());

    for invalid in ["rules: [\n", "", " \n\t "] {
        fs::write(&paths.rule_yaml, invalid).unwrap();
        assert!(engine.reload(ReloadTarget::All).is_err());
    }
    assert_eq!(engine.rules_snapshot().len(), 2);

    fs::write(&paths.rule_yaml, "rules: []\n").unwrap();
    assert!(engine.reload(ReloadTarget::All).unwrap());
    assert!(engine.rules_snapshot().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _keep_unused_imports_used(_: IpAddr, _: PathBuf) {}
