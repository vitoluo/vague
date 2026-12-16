use super::*;

#[test]
fn core_upgrade_guard_allows_only_one_active_task() {
    let active = Arc::new(AtomicBool::new(false));
    let first = CoreUpgradeGuard::try_acquire(active.clone()).expect("首次应获取更新守卫");
    assert!(CoreUpgradeGuard::try_acquire(active.clone()).is_none());

    drop(first);
    assert!(CoreUpgradeGuard::try_acquire(active).is_some());
}

#[test]
fn stale_core_upgrade_callback_cannot_clear_newer_busy_state() {
    let active = Arc::new(AtomicBool::new(false));
    let sequence = AtomicU64::new(0);
    let old_guard = CoreUpgradeGuard::try_acquire(active.clone()).expect("旧更新应启动");
    let old_operation = next_core_upgrade_operation(&sequence);
    drop(old_guard);

    let new_guard = CoreUpgradeGuard::try_acquire(active).expect("旧任务完成后新更新应启动");
    let new_operation = next_core_upgrade_operation(&sequence);
    let mut busy = true;

    if is_latest_core_upgrade(&sequence, old_operation) {
        busy = false;
    }
    assert!(busy, "迟到旧回调不得清除新更新忙状态");
    assert!(!is_latest_core_upgrade(&sequence, old_operation));

    if is_latest_core_upgrade(&sequence, new_operation) {
        busy = false;
    }
    assert!(!busy, "当前更新完成后应清除忙状态");
    drop(new_guard);
}

#[test]
fn homepage_visibility_and_refresh_interval_follow_dynamic_contract() {
    assert!(home_page_is_active(0));
    assert!(!home_page_is_active(1));
    assert_eq!(HOME_REFRESH_INTERVAL, Duration::from_secs(1));
}

#[test]
fn homepage_proxy_address_uses_api_bind_address() {
    let endpoint = business::ProxyEndpoint {
        host: "192.168.1.20".to_string(),
        ports: business::ProxyPorts { http: Some(7890) },
    };
    assert_eq!(
        business::proxy_address(&endpoint),
        Some("http://192.168.1.20:7890".to_string())
    );
}

#[test]
fn maps_outbound_mode_to_home_label() {
    assert_eq!(outbound_mode_label("rule"), "规则模式");
    assert_eq!(outbound_mode_label("global"), "全局模式");
    assert_eq!(outbound_mode_label("direct"), "直连模式");
    assert_eq!(outbound_mode_label("unknown"), "—");
    assert_eq!(
        outbound_mode_label(business::outbound_mode_str()),
        "规则模式"
    );
}
