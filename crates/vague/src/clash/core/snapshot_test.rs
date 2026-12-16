use std::sync::Arc;
use std::sync::atomic::Ordering;
#[cfg(not(feature = "integration-tests"))]
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::super::super::api::Configs;
use super::super::super::config_merge;
use super::super::snapshot::{
    advance_config_version, get_controller_snapshot, mark_snapshot_applying,
    publish_runtime_snapshot, subscribe_runtime_snapshot_events,
};
use super::super::types::ControllerSnapshot;
use super::super::update::verify_general_config;
use super::test_support::{SNAPSHOT_TEST_LOCK, publish_test_snapshot};

#[path = "../../../tests/support/forwarding.rs"]
#[cfg(not(feature = "integration-tests"))]
mod forwarding;
#[cfg(feature = "integration-tests")]
use super::super::test_harness::forwarding;
use forwarding::{TestForwardingLease, wait_for_ss_client_stop};

#[test]
fn public_controller_snapshot_is_unavailable_without_ready_receipt() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_runtime_snapshot(None).unwrap();
    assert!(get_controller_snapshot().unwrap().is_none());
}

#[test]
fn snapshot_broadcast_preserves_fast_unavailable_then_ready_edges() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_runtime_snapshot(None).unwrap();
    let mut events = subscribe_runtime_snapshot_events();
    let lease = ControllerSnapshot::test_fixture(20413, "fixture-secret");

    publish_runtime_snapshot(None).unwrap();
    publish_test_snapshot(&lease).unwrap();

    let saw_unavailable = matches!(events.try_recv(), Ok(None));
    let saw_ready = matches!(events.try_recv(), Ok(Some(_)));
    publish_runtime_snapshot(None).unwrap();

    assert!(saw_unavailable, "核心不可用事件不应被后续就绪事件覆盖");
    assert!(saw_ready, "后续完整就绪快照应保留在广播队列中");
}

#[test]
fn public_lease_requires_matching_receipt_and_live_generation() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let lease = ControllerSnapshot::test_fixture(20401, "fixture-secret");
    let snapshot = lease.0.as_ref();
    let mut incomplete = snapshot.clone();
    incomplete.inbound_generation = snapshot.inbound_generation.wrapping_add(1);
    publish_runtime_snapshot(Some(Arc::new(incomplete))).unwrap();
    assert!(get_controller_snapshot().unwrap().is_none());

    snapshot.identity.alive.store(false, Ordering::Release);
    publish_runtime_snapshot(Some(lease.0.clone())).unwrap();
    assert!(get_controller_snapshot().unwrap().is_none());
    publish_runtime_snapshot(None).unwrap();
}

#[test]
fn config_version_change_keeps_core_and_listener_identity_but_stales_old_lease() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let lease = ControllerSnapshot::test_fixture(20411, "fixture-secret");
    let identity = lease.0.identity.clone();
    let receipt = lease.0.receipt.clone();
    publish_runtime_snapshot(Some(lease.0.clone())).unwrap();
    let forwarding_lease = TestForwardingLease::capture().unwrap();
    let ss_client = forwarding_lease.ss_client().clone();

    mark_snapshot_applying(&lease).unwrap();
    assert!(!forwarding_lease.is_current());
    crate::runtime::block(wait_for_ss_client_stop(&ss_client))
        .expect("配置快照失效后SS客户端应停止");
    advance_config_version(&lease, lease.0.candidate.clone()).unwrap();

    let current = get_controller_snapshot().unwrap().unwrap();
    assert_eq!(current.core_generation(), lease.core_generation());
    assert_eq!(current.inbound_generation(), lease.inbound_generation());
    assert_eq!(current.config_version(), lease.config_version() + 1);
    assert!(Arc::ptr_eq(&current.0.identity, &identity));
    assert!(ss_client.is_stopped());
    assert!(
        current
            .0
            .receipt
            .as_ref()
            .zip(receipt.as_ref())
            .is_some_and(|(current, old)| Arc::ptr_eq(current, old))
    );
    assert!(!lease.is_current());
    assert!(current.is_current());
    publish_runtime_snapshot(None).unwrap();
}

fn build_updated_listener_candidate(lease: &ControllerSnapshot) -> Arc<config_merge::RuntimeCandidate> {
    let new_users = vec![
        config_merge::ControlledUser::new(
            "GLOBAL".into(),
            "u0".into(),
            config_merge::SensitiveString::new(STANDARD.encode([11_u8; 16])).unwrap(),
        )
        .unwrap(),
        config_merge::ControlledUser::new(
            "GroupA".into(),
            "u1".into(),
            config_merge::SensitiveString::new(STANDARD.encode([12_u8; 16])).unwrap(),
        )
        .unwrap(),
    ];
    let next_listener = Arc::new(
        config_merge::ControlledListener::with_users(
            lease.listener_name().to_owned(),
            lease.listener_endpoint(),
            config_merge::SensitiveString::new(lease.listener_password().to_owned()).unwrap(),
            new_users,
        )
        .unwrap(),
    );
    Arc::new(config_merge::RuntimeCandidate::test_fixture(
        next_listener,
        lease.candidate().controller().clone(),
    ))
}

#[test]
fn advance_config_version_syncs_updated_listener_users_and_verify_allows_absent_tun() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let lease = ControllerSnapshot::test_fixture(20431, "fixture-secret");
    publish_runtime_snapshot(Some(lease.0.clone())).unwrap();

    let next_candidate = build_updated_listener_candidate(&lease);
    mark_snapshot_applying(&lease).unwrap();
    advance_config_version(&lease, next_candidate).unwrap();
    let updated = get_controller_snapshot().unwrap().unwrap();
    assert_eq!(updated.listener_user_psks().len(), 2);
    assert!(updated.listener_user_psks().contains_key("GroupA"));
    publish_runtime_snapshot(None).unwrap();

    let candidate = lease.candidate();
    let base_configs = Configs {
        mode: "rule".into(),
        log_level: "info".into(),
        allow_lan: false,
        ipv6: false,
        port: 0,
        socks_port: 0,
        mixed_port: 0,
        bind_address: String::new(),
        tun: None,
    };
    assert!(verify_general_config(candidate, &base_configs).is_ok());

    let mut null_tun = base_configs.clone();
    null_tun.tun = Some(serde_json::Value::Null);
    assert!(verify_general_config(candidate, &null_tun).is_ok());

    let mut disabled_tun = base_configs.clone();
    disabled_tun.tun = Some(serde_json::json!({ "enable": false }));
    assert!(verify_general_config(candidate, &disabled_tun).is_ok());

    let mut enabled_tun = base_configs;
    enabled_tun.tun = Some(serde_json::json!({ "enable": true }));
    assert!(verify_general_config(candidate, &enabled_tun).is_err());
}
