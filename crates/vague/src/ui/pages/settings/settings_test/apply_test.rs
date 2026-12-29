use crate::config::{probe as probe_config, proxy_config};
use crate::ui::pages::settings::apply::{FailedSegments, SettingsDiff};
use crate::ui::pages::settings::new_state_from;

#[test]
fn settings_diff_is_empty_when_unchanged() {
    let settings = proxy_config::ProxyConfig::default();
    let probe = probe_config::ProbeConfig::default();
    let diff = SettingsDiff::compute(&settings, &settings, &probe, &probe);
    assert!(diff.is_empty());
}

#[test]
fn failed_probe_segment_preserves_draft_values() {
    let settings = proxy_config::ProxyConfig::default();
    let probe = probe_config::ProbeConfig::default();
    let state = new_state_from(settings.clone(), probe.clone());
    let mut view = crate::ui::pages::settings::lock_state(&state);
    view.text_draft.probe_auto_skip_ttl_days = "14".to_string();
    let failed = FailedSegments {
        probe: true,
        ..FailedSegments::default()
    };
    view.sync_committed_segments(&settings, &probe, &failed);
    assert_eq!(view.text_draft.probe_auto_skip_ttl_days, "14");

    view.sync_committed_segments(&settings, &probe, &FailedSegments::default());
    assert_eq!(
        view.text_draft.probe_auto_skip_ttl_days,
        probe.auto_skip_ttl_days.to_string()
    );
}

#[test]
fn dns_diff_and_clash_reload_flag_follow_changed_fields() {
    let committed = proxy_config::ProxyConfig::default();
    let probe = probe_config::ProbeConfig::default();

    let mut only_polluted = committed.clone();
    only_polluted.dns.polluted_dns = vec!["8.8.8.8".to_owned()];
    let diff = SettingsDiff::compute(&committed, &only_polluted, &probe, &probe);
    assert!(diff.dns);
    assert!(!diff.dns_clash_reload_needed);

    let mut default_changed = committed.clone();
    default_changed.dns.default_dns = vec!["223.5.5.5".to_owned()];
    let diff = SettingsDiff::compute(&committed, &default_changed, &probe, &probe);
    assert!(diff.dns);
    assert!(diff.dns_clash_reload_needed);

    let mut ech_changed = committed.clone();
    ech_changed.dns.clash_ech_dns = vec!["https://dns.alidns.com/dns-query".to_owned()];
    let diff = SettingsDiff::compute(&committed, &ech_changed, &probe, &probe);
    assert!(diff.dns);
    assert!(diff.dns_clash_reload_needed);
}

#[test]
fn failed_dns_segment_preserves_draft_values() {
    let settings = proxy_config::ProxyConfig::default();
    let probe = probe_config::ProbeConfig::default();
    let state = new_state_from(settings.clone(), probe.clone());
    let mut view = crate::ui::pages::settings::lock_state(&state);
    view.text_draft.dns_default = "223.5.5.5".to_owned();
    let failed = FailedSegments {
        dns: true,
        ..FailedSegments::default()
    };
    view.sync_committed_segments(&settings, &probe, &failed);
    assert_eq!(view.text_draft.dns_default, "223.5.5.5");

    view.sync_committed_segments(&settings, &probe, &FailedSegments::default());
    assert_eq!(
        view.text_draft.dns_default,
        settings.dns.default_dns.join(", ")
    );
}

#[test]
fn tun_diff_and_outbound_priority_flags_split_cleanly() {
    let committed = proxy_config::ProxyConfig::default();
    let probe = probe_config::ProbeConfig::default();

    let mut only_priority = committed.clone();
    only_priority.dns.outbound_priority = vague_rule::OutboundPriority::PreferIpv6;
    let diff = SettingsDiff::compute(&committed, &only_priority, &probe, &probe);
    assert!(diff.dns);
    assert!(!diff.dns_clash_reload_needed);
    assert!(!diff.tun);

    let mut only_fake_ip = committed.clone();
    only_fake_ip.tun.fake_ipv4_pool = "100.64.0.0/10".to_owned();
    let diff = SettingsDiff::compute(&committed, &only_fake_ip, &probe, &probe);
    assert!(diff.tun);
    assert!(diff.tun_fake_ip);
    assert!(!diff.tun_runtime);

    let mut only_mtu = committed.clone();
    only_mtu.tun.mtu = 1400;
    let diff = SettingsDiff::compute(&committed, &only_mtu, &probe, &probe);
    assert!(diff.tun);
    assert!(diff.tun_runtime);
    assert!(!diff.tun_fake_ip);
}

#[test]
fn execute_apply_plan_deduplicates_proxy_reload_and_formats_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vague_ipc::{ErrorCode, IpcError};
    use crate::ui::pages::settings::apply::execute_apply_plan;
    use crate::ui::pages::settings::effects::{BoxFuture, SettingsEffects};

    struct MockEffects {
        reload_proxy_calls: AtomicUsize,
        reload_clash_calls: AtomicUsize,
        refresh_os_proxy_calls: AtomicUsize,
        refresh_geodata_calls: AtomicUsize,
        reload_error: Option<IpcError>,
    }

    impl SettingsEffects for MockEffects {
        fn set_auto_start(&self, _enabled: bool) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn select_probe_proxy(&self, _target: String) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn reload_proxy_config(&self) -> BoxFuture<'_, Result<(), IpcError>> {
            let call = self.reload_proxy_calls.fetch_add(1, Ordering::SeqCst);
            let err = if call == 0 { self.reload_error } else { None };
            Box::pin(async move {
                match err {
                    Some(error) => Err(error),
                    None => Ok(()),
                }
            })
        }
        fn reload_clash_config(&self) -> BoxFuture<'_, Result<(), String>> {
            self.reload_clash_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
        fn set_proxy_bypass(&self, _values: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn refresh_system_proxy(
            &self,
            _proxy: proxy_config::ProxySettings,
        ) -> BoxFuture<'_, Result<(), String>> {
            self.refresh_os_proxy_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
        fn refresh_geodata(&self, _cfg: vague_rule::proxy_config::GeoDataConfig) {
            self.refresh_geodata_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = std::env::temp_dir().join(format!("vague_settings_apply_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    proxy_config::init_test_state(&root);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let committed = proxy_config::get();
    let probe = probe_config::ProbeConfig::default();

    // 1. Fake-IP 池与 outbound_priority 同改失败：仅触发 1 次主重载 + 1 次回滚重载，且磁盘恢复原值。
    let mut desired = committed.clone();
    desired.tun.fake_ipv4_pool = "100.64.0.0/10".to_owned();
    desired.dns.outbound_priority = vague_rule::OutboundPriority::PreferIpv6;
    let diff = SettingsDiff::compute(&committed, &desired, &probe, &probe);
    let effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: Some(IpcError::RemoteError(ErrorCode::TunDeviceNameConflict)),
    };
    let report = rt.block_on(execute_apply_plan(diff, desired, probe.clone(), &effects));
    assert_eq!(effects.reload_proxy_calls.load(Ordering::SeqCst), 2);
    assert_eq!(effects.reload_clash_calls.load(Ordering::SeqCst), 0);
    assert!(report.failed.tun && report.failed.dns);
    assert_eq!(
        report.errors,
        vec!["存在同名网卡，请修改TUN设备名后再试".to_owned()]
    );
    assert_eq!(proxy_config::get().tun.fake_ipv4_pool, committed.tun.fake_ipv4_pool);

    // 2. block_quic_proxy + dns + proxy_ingress + tun_fake_ip 组合变更：全部落盘后仅触发 1 次重载。
    let mut combo = proxy_config::get();
    combo.proxy.block_quic_proxy = false;
    combo.proxy.port = 7899;
    combo.tun.fake_ipv4_pool = "100.64.0.0/10".to_owned();
    combo.dns.polluted_dns = vec!["8.8.8.8".to_owned()];
    let combo_diff = SettingsDiff::compute(&proxy_config::get(), &combo, &probe, &probe);
    let combo_effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: None,
    };
    let combo_report = rt.block_on(execute_apply_plan(combo_diff, combo, probe.clone(), &combo_effects));
    assert!(combo_report.errors.is_empty());
    assert_eq!(combo_effects.reload_proxy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(combo_effects.refresh_os_proxy_calls.load(Ordering::SeqCst), 1);

    // 3. ProxyPortInUse 失败时回滚端口、返回含目标端口的错误文案且不刷新 OS 系统代理。
    let before_conflict = proxy_config::get();
    let mut conflict = before_conflict.clone();
    conflict.proxy.port = 17899;
    let conflict_diff = SettingsDiff::compute(&before_conflict, &conflict, &probe, &probe);
    let conflict_effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: Some(IpcError::RemoteError(ErrorCode::ProxyPortInUse)),
    };
    let conflict_report = rt.block_on(execute_apply_plan(
        conflict_diff,
        conflict,
        probe.clone(),
        &conflict_effects,
    ));
    assert_eq!(conflict_effects.reload_proxy_calls.load(Ordering::SeqCst), 2);
    assert_eq!(conflict_effects.refresh_os_proxy_calls.load(Ordering::SeqCst), 0);
    assert!(conflict_report.failed.proxy_ingress);
    assert!(
        conflict_report.errors.iter().any(|e| e.contains("17899")),
        "unexpected errors: {:?}",
        conflict_report.errors
    );
    assert_eq!(proxy_config::get().proxy.port, before_conflict.proxy.port);

    // 4. 仅变更 proxy_ingress 时保留磁盘已有的 block_quic_proxy。
    let mut ingress_only = proxy_config::get();
    assert!(!ingress_only.proxy.block_quic_proxy);
    ingress_only.proxy.port = 7895;
    let ingress_diff = SettingsDiff::compute(&proxy_config::get(), &ingress_only, &probe, &probe);
    let ingress_effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: None,
    };
    let ingress_report = rt.block_on(execute_apply_plan(
        ingress_diff,
        ingress_only,
        probe.clone(),
        &ingress_effects,
    ));
    assert!(ingress_report.errors.is_empty());
    assert_eq!(proxy_config::get().proxy.port, 7895);
    assert!(!proxy_config::get().proxy.block_quic_proxy);

    // 5. 仅修改 geodata：diff 非空、不发送 ReloadProxyConfig 且触发 refresh_geodata。
    let mut geo_only = proxy_config::get();
    geo_only.geodata.update_interval_days = 14;
    let geo_diff = SettingsDiff::compute(&proxy_config::get(), &geo_only, &probe, &probe);
    assert!(!geo_diff.is_empty());
    assert!(geo_diff.geodata);
    let geo_effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: None,
    };
    let geo_report = rt.block_on(execute_apply_plan(
        geo_diff,
        geo_only,
        probe.clone(),
        &geo_effects,
    ));
    assert!(geo_report.errors.is_empty());
    assert_eq!(geo_effects.reload_proxy_calls.load(Ordering::SeqCst), 0);
    assert_eq!(geo_effects.refresh_geodata_calls.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_config::get().geodata.update_interval_days, 14);

    // 6. geodata + tun 同改且核心 ReloadProxyConfig 失败：不回滚已写盘的 geodata 且仍触发 refresh_geodata。
    let before_geo_tun = proxy_config::get();
    let mut geo_tun = before_geo_tun.clone();
    geo_tun.geodata.geoip_url = "https://example.com/custom-geoip.dat".to_owned();
    geo_tun.tun.mtu = 1450;
    let geo_tun_diff = SettingsDiff::compute(&before_geo_tun, &geo_tun, &probe, &probe);
    let geo_tun_effects = MockEffects {
        reload_proxy_calls: AtomicUsize::new(0),
        reload_clash_calls: AtomicUsize::new(0),
        refresh_os_proxy_calls: AtomicUsize::new(0),
        refresh_geodata_calls: AtomicUsize::new(0),
        reload_error: Some(IpcError::RemoteError(ErrorCode::TunDeviceNameConflict)),
    };
    let geo_tun_report = rt.block_on(execute_apply_plan(
        geo_tun_diff,
        geo_tun,
        probe,
        &geo_tun_effects,
    ));
    assert!(geo_tun_report.failed.tun);
    assert!(!geo_tun_report.failed.geodata);
    assert_eq!(geo_tun_effects.refresh_geodata_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        proxy_config::get().geodata.geoip_url,
        "https://example.com/custom-geoip.dat"
    );
    assert_eq!(proxy_config::get().tun.mtu, before_geo_tun.tun.mtu);

    let _ = std::fs::remove_dir_all(&root);
}
