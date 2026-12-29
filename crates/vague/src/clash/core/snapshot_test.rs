use std::sync::Arc;
use std::sync::atomic::Ordering;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::super::super::config_merge;
use super::super::snapshot::{
    advance_config_version, get_controller_snapshot, mark_snapshot_applying,
    publish_runtime_snapshot, subscribe_runtime_snapshot_events,
};
use super::super::types::ControllerSnapshot;
use super::test_support::{SNAPSHOT_TEST_LOCK, publish_test_snapshot};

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
    let mut applying = snapshot.clone();
    applying.availability = super::super::types::CoreAvailability::Applying;
    publish_runtime_snapshot(Some(Arc::new(applying))).unwrap();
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
    publish_runtime_snapshot(Some(lease.0.clone())).unwrap();
    let mut events = subscribe_runtime_snapshot_events();

    mark_snapshot_applying(&lease).unwrap();
    assert!(!lease.is_current());
    let applying_event = events.try_recv().unwrap().unwrap();
    assert!(!applying_event.is_ready());
    advance_config_version(&lease, lease.0.candidate.clone()).unwrap();

    let current = get_controller_snapshot().unwrap().unwrap();
    assert_eq!(current.core_generation(), lease.core_generation());
    assert_eq!(current.config_version(), lease.config_version() + 1);
    assert!(Arc::ptr_eq(&current.0.identity, &identity));
    assert!(matches!(events.try_recv(), Ok(Some(_))));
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
            lease.0.listener.name().to_owned(),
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
fn advance_config_version_syncs_updated_listener_users() {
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
}
