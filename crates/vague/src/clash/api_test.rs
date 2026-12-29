use super::{LogLine, MemorySnapshot, ProxyEntry, encode_path_segment};

#[test]
fn api_lease_rejects_old_same_core_configuration_revision() {
    let _lock = super::super::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let old = super::super::core::ControllerSnapshot::test_fixture(20419, "api-secret");
    super::super::core::tests::publish_test_snapshot(&old).unwrap();
    crate::event::publish_core_state(true, old.core_generation(), old.config_version());
    let old_state = *crate::event::subscribe_core_state().borrow();
    let old_controller = super::Controller { lease: old.clone() };
    assert!(old_controller.ensure_current().is_ok());
    assert!(old_state.is_current());

    super::super::core::mark_snapshot_applying(&old).unwrap();
    super::super::core::advance_config_version(&old, old.candidate().clone()).unwrap();

    assert!(matches!(
        old_controller.ensure_current(),
        Err(super::ApiError::StaleSnapshot)
    ));
    let current = super::super::core::get_controller_snapshot()
        .unwrap()
        .unwrap();
    assert_eq!(current.core_generation(), old.core_generation());
    assert_eq!(current.config_version(), old.config_version() + 1);
    let current_state = *crate::event::subscribe_core_state().borrow();
    assert!(!old_state.is_current());
    assert!(current_state.is_current());
    assert!(
        super::Controller { lease: current }
            .ensure_current()
            .is_ok()
    );

    super::super::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, old.core_generation(), 0);
}

#[test]
fn structured_log_response_reads_required_fields_and_ignores_fields() {
    let line: LogLine = serde_json::from_value(serde_json::json!({
        "time": "08:00:01",
        "level": "warning",
        "message": "连接失败",
        "fields": [{"key": "host", "value": "example.com"}]
    }))
    .unwrap();

    assert_eq!(line.time, "08:00:01");
    assert_eq!(line.level, "warning");
    assert_eq!(line.message, "连接失败");
}

#[test]
fn structured_log_response_preserves_warn_level_for_domain_normalization() {
    let line: LogLine = serde_json::from_value(serde_json::json!({
        "time": "08:00:02",
        "level": "warn",
        "message": "核心警告"
    }))
    .unwrap();

    assert_eq!(line.level, "warn");
}

#[test]
fn encodes_path_segment_reserved_characters() {
    assert_eq!(encode_path_segment("A proxy"), "A%20proxy");
    assert_eq!(encode_path_segment("节点"), "%E8%8A%82%E7%82%B9");
    assert_eq!(encode_path_segment("a/b"), "a%2Fb");
    assert_eq!(encode_path_segment("a?b#c%"), "a%3Fb%23c%25");
    assert_eq!(encode_path_segment("-._~"), "-._~");
}

#[test]
fn api_models_map_actual_proxy_and_memory_fields() {
    let proxy: ProxyEntry = serde_json::from_value(serde_json::json!({
        "name": "Group",
        "type": "Selector",
        "now": "DIRECT",
        "all": ["DIRECT", "REJECT"],
        "testUrl": "https://example.com",
        "history": [{ "time": "2026-08-12T00:00:00Z", "delay": 42 }]
    }))
    .unwrap();
    assert_eq!(proxy.name, "Group");
    assert_eq!(proxy.now.as_deref(), Some("DIRECT"));
    assert_eq!(proxy.all, ["DIRECT", "REJECT"]);
    assert_eq!(proxy.test_url.as_deref(), Some("https://example.com"));
    assert_eq!(proxy.history.len(), 1);
    assert_eq!(proxy.history[0].delay, 42);

    let memory: MemorySnapshot = serde_json::from_value(serde_json::json!({
        "inuse": 1024,
        "oslimit": 0
    }))
    .unwrap();
    assert_eq!(memory.inuse, 1024);
}
