use crate::config::{probe as probe_config, proxy_config};
use crate::ui::pages::settings::{lock_state, new_state_from};

#[test]
fn collapsed_advanced_probe_settings_are_still_validated() {
    let committed_probe = probe_config::ProbeConfig::default();
    let state = new_state_from(proxy_config::ProxyConfig::default(), committed_probe.clone());
    let mut view = lock_state(&state);
    assert!(!view.advanced_probe_open);

    // 0 表示禁用聚合 -> 合法
    view.text_draft.probe_subdomain_aggregate_threshold = "0".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_ok());

    // 1 被拒绝
    view.text_draft.probe_subdomain_aggregate_threshold = "1".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_err());

    // 2 和 5 合法
    view.text_draft.probe_subdomain_aggregate_threshold = "2".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_ok());
    view.text_draft.probe_subdomain_aggregate_threshold = "5".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_ok());

    // TTL 0 被拒绝，1 和 7 合法
    view.text_draft.probe_auto_skip_ttl_days = "0".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_err());
    view.text_draft.probe_auto_skip_ttl_days = "1".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_ok());
    view.text_draft.probe_auto_skip_ttl_days = "7".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_ok());
}

#[test]
fn low_speed_probe_bounds_are_enforced() {
    let committed_probe = probe_config::ProbeConfig::default();
    let state = new_state_from(proxy_config::ProxyConfig::default(), committed_probe.clone());
    let mut view = lock_state(&state);
    view.probe_draft.low_speed.enabled = true;

    view.text_draft.probe_direct_kb_per_second = "100".to_string();
    view.text_draft.probe_min_proxy_kb_per_second = "50".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_err());

    view.text_draft.probe_min_proxy_kb_per_second = "100".to_string();
    view.text_draft.probe_proxy_speed_ratio = "21.0".to_string();
    assert!(view.resolve_probe_draft(&committed_probe).is_err());
}
