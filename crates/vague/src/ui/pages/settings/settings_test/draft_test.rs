use crate::config::{probe as probe_config, proxy_config};
use crate::ui::pages::settings::apply::SettingsDiff;
use crate::ui::pages::settings::{lock_state, new_state_from};

#[test]
fn proxy_accordion_sections_default_open_and_collapsed_drafts_still_validate() {
    let committed = proxy_config::ProxyConfig::default();
    let committed_probe = probe_config::ProbeConfig::default();
    let state = new_state_from(committed.clone(), committed_probe.clone());
    let mut view = lock_state(&state);

    assert!(view.proxy_system_section_open);
    assert!(view.proxy_tun_section_open);
    assert!(view.proxy_dns_section_open);
    assert!(view.proxy_geodata_section_open);

    // 任一项或两项收起时，系统代理与 TUN 草稿修改仍触发脏状态、校验与 diff。
    view.proxy_system_section_open = false;
    view.text_draft.proxy_port = "0".to_string();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.resolve_draft_settings(&committed_probe).is_err());

    view.text_draft.proxy_port = "7891".to_string();
    view.proxy_draft.proxy.allow_lan = true;
    view.text_draft.bind_address = "not-an-ip".to_string();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.resolve_draft_settings(&committed_probe).is_err());

    view.proxy_draft.proxy.allow_lan = false;
    assert!(view.resolve_draft_settings(&committed_probe).is_ok());

    view.text_draft.bind_address = "127.0.0.1".to_string();
    view.proxy_tun_section_open = false;
    view.text_draft.tun_mtu = "500".to_string();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.resolve_draft_settings(&committed_probe).is_err());

    view.text_draft.tun_mtu = "1400".to_string();
    view.proxy_draft.tun.exclude_address = vec!["invalid-cidr".to_string()];
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.resolve_draft_settings(&committed_probe).is_err());

    view.proxy_draft.tun.exclude_address = vec!["10.0.0.0/8".to_string()];
    assert!(view.recompute_dirty(&committed, &committed_probe));
    let (desired, desired_probe) = view
        .resolve_draft_settings(&committed_probe)
        .expect("合法输入应通过校验");
    let diff = SettingsDiff::compute(&committed, &desired, &committed_probe, &desired_probe);
    assert!(diff.proxy_ingress);
    assert!(diff.tun);

    // DNS 手风琴收起时仍正常解析逗号列表、校验错误且超过 2 个不阻断。
    view.proxy_dns_section_open = false;
    view.text_draft.dns_default = "invalid".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_some());

    view.text_draft.dns_default = "119.29.29.29, 223.5.5.5, 114.114.114.114".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_none());
    let (desired_dns, _) = view
        .resolve_draft_settings(&committed_probe)
        .expect("超过 2 个 DNS 上游不应阻断保存");
    assert_eq!(
        desired_dns.dns.default_dns,
        vec!["119.29.29.29", "223.5.5.5", "114.114.114.114"]
    );
    let dns_diff =
        SettingsDiff::compute(&committed, &desired_dns, &committed_probe, &committed_probe);
    assert!(dns_diff.dns);
    assert!(dns_diff.dns_clash_reload_needed);

    // Fake-IP 池草稿非法拒绝、合法自动归零归一化（先复位前面用例修改的 TUN 运行时字段）。
    view.text_draft.tun_mtu = committed.tun.mtu.to_string();
    view.proxy_draft.tun.exclude_address = committed.tun.exclude_address.clone();
    view.text_draft.tun_fake_ipv4_pool = "127.0.0.0/8".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_some());

    view.text_draft.tun_fake_ipv4_pool = " 100.64.5.6/10 ".to_owned();
    view.text_draft.tun_fake_ipv6_pool = " fd00:2::1/64 ".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_none());
    let (desired_pool, _) = view.resolve_draft_settings(&committed_probe).unwrap();
    assert_eq!(desired_pool.tun.fake_ipv4_pool, "100.64.0.0/10");
    assert_eq!(desired_pool.tun.fake_ipv6_pool, "fd00:2::/64");
    let pool_diff =
        SettingsDiff::compute(&committed, &desired_pool, &committed_probe, &committed_probe);
    assert!(pool_diff.tun);
    assert!(pool_diff.tun_fake_ip);
    assert!(!pool_diff.tun_runtime);

    // TUN 保存失败时保留草稿，成功时回填已提交值。
    let failed = crate::ui::pages::settings::apply::FailedSegments {
        tun: true,
        ..Default::default()
    };
    view.sync_committed_segments(&committed, &committed_probe, &failed);
    assert_eq!(view.text_draft.tun_fake_ipv4_pool, " 100.64.5.6/10 ");
    view.sync_committed_segments(&committed, &committed_probe, &Default::default());
    assert_eq!(
        view.text_draft.tun_fake_ipv4_pool,
        committed.tun.fake_ipv4_pool
    );
    assert_eq!(
        view.text_draft.tun_fake_ipv6_pool,
        committed.tun.fake_ipv6_pool
    );

    // GeoData 手风琴收起时仍正常校验 URL 与更新周期，且失败保留草稿。
    view.proxy_geodata_section_open = false;
    view.text_draft.geodata_geoip_url = "ftp://bad.example/geoip.dat".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_some());

    view.text_draft.geodata_geoip_url = " https://example.com/geoip.dat ".to_owned();
    view.text_draft.geodata_update_interval_days = "366".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_some());

    view.text_draft.geodata_update_interval_days = "0".to_owned();
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert!(view.validation_error.is_none());
    let (desired_geo, _) = view.resolve_draft_settings(&committed_probe).unwrap();
    assert_eq!(desired_geo.geodata.geoip_url, "https://example.com/geoip.dat");
    assert_eq!(desired_geo.geodata.update_interval_days, 0);

    let geo_failed = crate::ui::pages::settings::apply::FailedSegments {
        geodata: true,
        ..Default::default()
    };
    view.sync_committed_segments(&committed, &committed_probe, &geo_failed);
    assert_eq!(
        view.text_draft.geodata_geoip_url,
        " https://example.com/geoip.dat "
    );
    view.sync_committed_segments(&committed, &committed_probe, &Default::default());
    assert_eq!(view.text_draft.geodata_geoip_url, committed.geodata.geoip_url);
    assert_eq!(
        view.text_draft.geodata_update_interval_days,
        committed.geodata.update_interval_days.to_string()
    );

    // 外部切换 routing_mode 不应导致设置页误报未保存脏态。
    let mut mode_changed = committed;
    mode_changed.routing_mode = proxy_config::RoutingMode::Global;
    assert!(!view.recompute_dirty(&mode_changed, &committed_probe));
}
