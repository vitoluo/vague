use super::{
    ConnectionTab, ConnectionsViewState, SharedConnectionsState, SortColumn, SortDirection,
    SortState, VisibleConnection, apply_snapshot_to_state, build_connection_row,
    clear_history_local, clear_runtime, cycle_sort, detail_fields, format_bytes, format_rate,
    lock_state, matches_query_lowercase, remove_history_local, secondary_text, start_recorder,
    sync_visible_rows, visible_connections,
};
use crate::ConnectionRow;
use crate::consts::MAX_CONNECTION_HISTORY;
use crate::controller::common::business::TrackerEvent;
use crate::event::CoreState;
use slint::{Model, ModelRc, SharedString, VecModel};
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};
use vague_core::tracker::{
    ConnectionSnapshot, InboundType, NetworkType, TrackerSnapshot, TrafficSummary,
};

fn new_state() -> SharedConnectionsState {
    Arc::new(Mutex::new(ConnectionsViewState::default()))
}

fn project_rows(state: &ConnectionsViewState) -> Vec<ConnectionRow> {
    visible_connections(state)
        .iter()
        .map(build_connection_row)
        .collect()
}

fn apply_snapshot(state: &SharedConnectionsState, connections: Vec<ConnectionSnapshot>) {
    apply_snapshot_to_state(&mut lock_state(state), connections, Vec::new());
}

fn matches_query(record: &ConnectionSnapshot, query: &str) -> bool {
    let query_lower = query.to_ascii_lowercase();
    matches_query_lowercase(record, &query_lower)
}

fn entry(id: u64, host: &str, upload: u64, download: u64) -> ConnectionSnapshot {
    ConnectionSnapshot {
        id,
        inbound_type: InboundType::Http,
        network: NetworkType::Tcp,
        host: host.to_string(),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        source_port: 50000 + (id % 1000) as u16,
        process_name: Some("app.exe".to_string()),
        process_path: Some("C:\\App\\app.exe".to_string()),
        rule_type: "DOMAIN".to_string(),
        rule_payload: host.to_string(),
        outbound: "DIRECT".to_string(),
        upload_bytes: upload,
        download_bytes: download,
        upload_rate: 128,
        download_rate: 1024,
        start_time: format!("2026-12-07T08:00:{:02}+08:00", id % 60),
    }
}

fn detail_record(process_path: Option<&str>) -> ConnectionSnapshot {
    let mut record = entry(42, "alpha.example", 2048, 4096);
    record.inbound_type = InboundType::Tun;
    record.network = NetworkType::Udp;
    record.process_path = process_path.map(str::to_string);
    record
}

fn expected_detail_labels_with_path() -> Vec<&'static str> {
    vec![
        "连接 ID",
        "入站类型",
        "网络协议",
        "目标主机",
        "目标 IP",
        "目标端口",
        "源 IP",
        "源端口",
        "进程名称",
        "进程路径",
        "匹配规则",
        "规则内容",
        "出站目标",
        "已上传",
        "已下载",
        "上传速度",
        "下载速度",
        "建立时间",
    ]
}

fn snapshot(connections: Vec<ConnectionSnapshot>) -> TrackerSnapshot {
    TrackerSnapshot {
        summary: TrafficSummary::default(),
        connections,
        closed_connections: Vec::new(),
    }
}

fn publish_test_core(port: u16) -> (crate::clash::core::ControllerSnapshot, CoreState) {
    let snapshot =
        crate::clash::core::ControllerSnapshot::test_fixture(port, "connection-test-secret");
    crate::clash::core::tests::publish_test_snapshot(&snapshot).unwrap();
    let core_state = CoreState {
        running: true,
        generation: snapshot.core_generation(),
        config_version: snapshot.config_version(),
    };
    crate::event::publish_core_state(
        core_state.running,
        core_state.generation,
        core_state.config_version,
    );
    (snapshot, core_state)
}

fn clear_test_core(generation: u64) {
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, generation.wrapping_add(1), 0);
}

fn visible_item(
    id: u64,
    host: &str,
    download_rate: u64,
    download_bytes: u64,
    process: &str,
) -> VisibleConnection {
    let mut record = entry(id, host, 0, download_bytes);
    record.download_rate = download_rate;
    record.upload_rate = 0;
    record.process_name = Some(process.to_string());
    record.rule_type.clear();
    record.rule_payload.clear();
    record.outbound.clear();
    VisibleConnection {
        identity: id.to_string(),
        record: Arc::new(record),
    }
}

#[test]
fn sync_rows_model_reuses_nested_models_and_updates_data() {
    let old_cells = Rc::new(VecModel::from(vec![
        SharedString::from("旧主机"),
        SharedString::from("0 B/s"),
        SharedString::from("0 B/s"),
        SharedString::from("0 B"),
        SharedString::from("0 B"),
    ]));
    let rows = Rc::new(VecModel::from(vec![ConnectionRow {
        id: "old-id".into(),
        cells: ModelRc::from(old_cells.clone()),
        secondary_content: "旧信息".into(),
    }]));
    let rows_identity = ModelRc::from(rows.clone());

    sync_visible_rows(
        &rows,
        vec![
            visible_item(11, "新主机", 1024, 2048, "新进程"),
            visible_item(12, "第二行", 0, 0, "第二进程"),
        ],
    );

    assert_eq!(rows_identity, ModelRc::from(rows.clone()));
    assert_eq!(rows.row_count(), 2);
    let first = rows.row_data(0).unwrap();
    assert_eq!(first.id, SharedString::from("11"));
    assert_eq!(
        first.secondary_content,
        SharedString::from("新进程 · HTTP · TCP")
    );
    assert_eq!(first.cells, ModelRc::from(old_cells.clone()));
    assert_eq!(old_cells.row_count(), 5);
    assert_eq!(old_cells.row_data(0), Some(SharedString::from("新主机")));
    assert_eq!(old_cells.row_data(1), Some(SharedString::from("1.0 KB/s")));
    assert_eq!(old_cells.row_data(3), Some(SharedString::from("2.0 KB")));

    sync_visible_rows(&rows, vec![visible_item(13, "最终主机", 0, 0, "最终信息")]);

    assert_eq!(rows.row_count(), 1);
    assert_eq!(old_cells.row_count(), 5);
    assert_eq!(old_cells.row_data(0), Some(SharedString::from("最终主机")));
    assert_eq!(rows.row_data(0).unwrap().id, SharedString::from("13"));
}

#[test]
fn secondary_text_formats_inbound_network_outbound_and_rule() {
    let mut record = entry(1, "example.com", 0, 0);
    record.inbound_type = InboundType::Internal;
    record.network = NetworkType::Udp;
    record.outbound = "ProxyA".to_string();
    record.rule_type = "DOMAIN-SUFFIX".to_string();
    record.rule_payload = "example.com".to_string();
    assert_eq!(
        secondary_text(&record),
        "app.exe · 内部 · UDP · ProxyA · DOMAIN-SUFFIX: example.com"
    );
}

#[test]
fn first_frame_only_establishes_active_baseline() {
    let state = new_state();
    apply_snapshot(&state, vec![entry(1, "a.example", 1, 2)]);
    let state = state.lock().unwrap();
    assert!(state.closed.is_empty());
    assert_eq!(state.active_by_id.len(), 1);
}

#[test]
fn clear_runtime_removes_active_history_and_detail_without_losing_preferences() {
    let state = new_state();
    apply_snapshot(&state, vec![entry(1, "a.example", 1, 2)]);
    apply_snapshot(&state, Vec::new());
    let previous_token = {
        let mut view = state.lock().unwrap();
        view.helper_session_id = Some(9);
        view.detail_identity = Some("history-1".to_string());
        view.busy = true;
        view.error = "旧错误".to_string();
        view.toast = "旧提示".to_string();
        view.query = "保留筛选".to_string();
        view.selected_tab = ConnectionTab::Closed;
        view.operation_token
    };

    clear_runtime(&state);

    let view = state.lock().unwrap();
    assert!(view.active_by_id.is_empty());
    assert!(view.closed.is_empty());
    assert!(view.helper_session_id.is_none());
    assert!(!view.initialized);
    assert!(!view.busy);
    assert!(view.error.is_empty());
    assert!(view.toast.is_empty());
    assert!(view.detail_identity.is_none());
    assert_ne!(view.operation_token, previous_token);
    assert_eq!(view.query, "保留筛选");
    assert_eq!(view.selected_tab, ConnectionTab::Closed);
}

#[test]
fn archives_subsequent_difference_and_allows_reappearing_connection() {
    let state = new_state();
    apply_snapshot(
        &state,
        vec![entry(1, "a.example", 1, 2), entry(2, "b.example", 3, 4)],
    );
    apply_snapshot(&state, vec![entry(2, "b.example", 4, 5)]);
    apply_snapshot(&state, vec![entry(1, "a.example", 8, 9)]);
    apply_snapshot(&state, Vec::new());
    let state = state.lock().unwrap();
    assert!(state.active_by_id.is_empty());
    assert_eq!(state.closed.len(), 3);
    assert_eq!(state.closed[0].record.id, 1);
    assert_eq!(state.closed[1].record.id, 2);
    assert_eq!(state.closed[2].record.id, 1);
}

#[test]
fn history_keeps_only_latest_thousand_complete_records() {
    let state = new_state();
    for index in 0..=MAX_CONNECTION_HISTORY {
        let id = index as u64;
        apply_snapshot(&state, vec![entry(id, &format!("{id}.example"), id, 0)]);
        apply_snapshot(&state, Vec::new());
    }

    let view = state.lock().unwrap();
    assert_eq!(view.closed.len(), MAX_CONNECTION_HISTORY);
    assert_eq!(view.closed.front().unwrap().record.id, 1000);
    assert_eq!(view.closed.back().unwrap().record.id, 1);
    assert_eq!(
        detail_fields(&view.closed.front().unwrap().record).len(),
        expected_detail_labels_with_path().len()
    );
}

#[test]
fn core_provided_rates_are_preserved_directly() {
    let state = new_state();
    let mut item = entry(1, "a.example", 100, 600);
    item.upload_rate = 0;
    item.download_rate = 800;
    apply_snapshot(&state, vec![item]);
    let state = state.lock().unwrap();
    let record = &state.active_by_id[&1];
    assert_eq!(record.upload_rate, 0);
    assert_eq!(record.download_rate, 800);
}

#[test]
fn consumes_latest_snapshot_and_archives_after_lag() {
    let (sender, mut receiver) = broadcast::channel(1);
    sender
        .send(snapshot(vec![entry(1, "a.example", 1, 1)]))
        .unwrap();
    sender
        .send(snapshot(vec![entry(1, "a.example", 2, 2)]))
        .unwrap();
    assert!(matches!(
        receiver.try_recv(),
        Err(broadcast::error::TryRecvError::Lagged(_))
    ));
    let state = new_state();
    let latest = receiver.try_recv().unwrap();
    apply_snapshot(&state, latest.connections);
    apply_snapshot(&state, Vec::new());
    assert_eq!(state.lock().unwrap().closed.len(), 1);
}

#[test]
fn recorder_rejects_old_config_revision_and_archives_on_helper_session_switch() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let (sender, receiver) = mpsc::channel(8);
    let (fixture, initial_core_state) = publish_test_core(20457);
    let (core_sender, core_state) = tokio::sync::watch::channel(initial_core_state);
    let recorder = start_recorder(receiver, core_state);
    let state = recorder.state();

    // 1. 会话 100 推入 id=1 并被详情弹窗选中，然后会话结束归档至历史并清理 active detail_identity。
    crate::runtime::block(sender.send(TrackerEvent::Snapshot {
        helper_session_id: 100,
        core_state: initial_core_state,
        snapshot: snapshot(vec![entry(1, "session1.example", 10, 20)]),
    }))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if state.lock().unwrap().active_by_id.contains_key(&1) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    state.lock().unwrap().detail_identity = Some("1".to_string());

    crate::runtime::block(sender.send(TrackerEvent::SessionEnded {
        helper_session_id: 100,
    }))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let view = state.lock().unwrap();
        if view.active_by_id.is_empty() && view.closed.len() == 1 {
            break;
        }
        drop(view);
        thread::sleep(Duration::from_millis(10));
    }
    {
        let view = state.lock().unwrap();
        assert_eq!(view.closed.len(), 1);
        assert_eq!(view.closed[0].record.host, "session1.example");
        assert!(view.detail_identity.is_none());
    }

    // 2. 会话 101 也分配 id=1，随后直接切换到会话 102（未先收到 SessionEnded），同样归档旧连接防串号。
    crate::runtime::block(sender.send(TrackerEvent::Snapshot {
        helper_session_id: 101,
        core_state: initial_core_state,
        snapshot: snapshot(vec![entry(1, "session2.example", 30, 40)]),
    }))
    .unwrap();
    crate::runtime::block(sender.send(TrackerEvent::Snapshot {
        helper_session_id: 102,
        core_state: initial_core_state,
        snapshot: snapshot(vec![entry(1, "session3.example", 50, 60)]),
    }))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let view = state.lock().unwrap();
        if view.helper_session_id == Some(102) && view.closed.len() == 2 {
            break;
        }
        drop(view);
        thread::sleep(Duration::from_millis(10));
    }
    {
        let view = state.lock().unwrap();
        assert_eq!(view.active_by_id[&1].host, "session3.example");
        assert_eq!(view.closed.len(), 2);
        assert_eq!(view.closed[0].record.host, "session2.example");
    }

    // 3. 配置修订变更后丢弃旧修订事件，接收新修订事件，同时保留已关闭历史。
    crate::clash::core::mark_snapshot_applying(&fixture).unwrap();
    crate::clash::core::advance_config_version(&fixture, fixture.candidate().clone()).unwrap();
    let updated = crate::clash::core::get_controller_snapshot()
        .unwrap()
        .unwrap();
    let updated_core_state = CoreState {
        running: true,
        generation: updated.core_generation(),
        config_version: updated.config_version(),
    };
    core_sender.send_replace(updated_core_state);
    crate::runtime::block(sender.send(TrackerEvent::Snapshot {
        helper_session_id: 102,
        core_state: initial_core_state,
        snapshot: snapshot(vec![entry(99, "stale.example", 2, 2)]),
    }))
    .unwrap();
    crate::runtime::block(sender.send(TrackerEvent::Snapshot {
        helper_session_id: 103,
        core_state: updated_core_state,
        snapshot: snapshot(vec![entry(2, "new.example", 3, 3)]),
    }))
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let state = state.lock().unwrap();
        if state.active_by_id.contains_key(&2) && state.closed.len() == 2 {
            break;
        }
        drop(state);
        thread::sleep(Duration::from_millis(10));
    }
    let state = state.lock().unwrap();
    assert_eq!(state.active_by_id.len(), 1);
    assert!(state.active_by_id.contains_key(&2));
    assert_eq!(state.closed.len(), 2);
    drop(state);

    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    let stopped = CoreState {
        running: false,
        generation: updated_core_state.generation.wrapping_add(1),
        config_version: 0,
    };
    crate::event::publish_core_state(stopped.running, stopped.generation, stopped.config_version);
    core_sender.send_replace(stopped);
    drop(sender);
    clear_test_core(stopped.generation);
}

#[test]
fn search_format_and_sort_cycle_follow_page_semantics() {
    let record = entry(1, "Example.COM", 0, 0);
    assert!(matches_query(&record, "example"));
    assert!(!matches_query(&record, "rule-not-found"));
    assert_eq!(format_bytes(1024), "1.0 KB");
    assert_eq!(format_rate(1024.0), "1.0 KB/s");

    let default = SortState::default();
    let descending = cycle_sort(default, SortColumn::Host);
    let ascending = cycle_sort(descending, SortColumn::Host);
    assert_eq!(descending.direction, SortDirection::Desc);
    assert_eq!(ascending.direction, SortDirection::Asc);
    assert_eq!(cycle_sort(ascending, SortColumn::Host), default);
}

#[test]
fn two_tabs_filter_and_tri_state_sort_raw_values_separately() {
    let state = new_state();
    let mut first = entry(1, "alpha.example", 1, 20);
    first.rule_type = "MATCH-A".to_string();
    let mut second = entry(2, "beta.example", 2, 40);
    second.rule_type = "MATCH-B".to_string();
    apply_snapshot(&state, vec![first, second]);
    apply_snapshot(&state, vec![entry(2, "beta.example", 3, 60)]);

    {
        let mut view = state.lock().unwrap();
        view.sort = SortState {
            column: Some(SortColumn::Download),
            direction: SortDirection::Desc,
        };
    }
    let view = state.lock().unwrap().clone();
    let active = visible_connections(&view);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].identity, "2");

    let mut view = view;
    view.selected_tab = ConnectionTab::Closed;
    view.query = "alpha".to_string();
    let closed = visible_connections(&view);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].identity, "history-1");
    assert_eq!(project_rows(&view).len(), 1);
}

#[test]
fn details_include_18_core_fields_and_omit_missing_process_path() {
    let with_path = detail_fields(&detail_record(Some("C:\\App\\app.exe")));
    let labels_with = with_path
        .iter()
        .map(|(label, _)| label.as_str())
        .collect::<Vec<_>>();
    assert_eq!(labels_with, expected_detail_labels_with_path());
    assert_eq!(with_path.len(), 18);
    assert_eq!(
        with_path
            .iter()
            .find(|(label, _)| label == "入站类型")
            .unwrap()
            .1,
        "TUN"
    );
    assert_eq!(
        with_path
            .iter()
            .find(|(label, _)| label == "已下载")
            .unwrap()
            .1,
        "4.0 KB"
    );

    let without_path = detail_fields(&detail_record(None));
    let labels_without = without_path
        .iter()
        .map(|(label, _)| label.as_str())
        .collect::<Vec<_>>();
    assert_eq!(without_path.len(), 17);
    assert!(!labels_without.contains(&"进程路径"));
}

#[test]
fn history_remove_matches_exactly_and_clear_isolated_from_active() {
    let state = new_state();
    apply_snapshot(
        &state,
        vec![entry(1, "a.example", 1, 1), entry(2, "b.example", 1, 1)],
    );
    apply_snapshot(&state, vec![entry(2, "b.example", 2, 2)]);
    apply_snapshot(&state, Vec::new());
    assert!(remove_history_local(&state, "history-1"));
    assert!(!remove_history_local(&state, "history-1"));
    assert!(clear_history_local(&state));
    let view = state.lock().unwrap();
    assert!(view.closed.is_empty());
    assert!(view.active_by_id.is_empty());
}

#[test]
fn rejects_history_actions_when_busy() {
    let state = new_state();
    apply_snapshot(&state, vec![entry(1, "a.example", 1, 1)]);
    apply_snapshot(&state, Vec::new());
    state.lock().unwrap().busy = true;
    assert!(!remove_history_local(&state, "history-1"));
    assert!(!clear_history_local(&state));
    assert_eq!(state.lock().unwrap().closed.len(), 1);
}

#[test]
fn closed_connections_archive_short_lived_and_deduplicate_with_active_diff() {
    let state = new_state();

    // 首帧即可归档 1 秒内结束的短连接。
    let short_closed = entry(10, "short.example", 111, 222);
    let long_active = entry(20, "long.example", 100, 200);
    apply_snapshot_to_state(
        &mut lock_state(&state),
        vec![long_active],
        vec![short_closed],
    );
    {
        let view = lock_state(&state);
        assert_eq!(view.active_by_id.len(), 1);
        assert_eq!(view.closed.len(), 1);
        assert_eq!(view.closed[0].record.host, "short.example");
        assert_eq!(view.closed[0].record.upload_bytes, 111);
    }

    // 长连接在下一帧进入 closed_connections（带最终字节数）：只归档一次且保留最终字节。
    let long_final = entry(20, "long.example", 999, 8888);
    let vanished_active = entry(30, "vanish.example", 50, 60);
    apply_snapshot_to_state(
        &mut lock_state(&state),
        vec![vanished_active],
        vec![long_final],
    );
    {
        let view = lock_state(&state);
        assert_eq!(view.closed.len(), 2);
        assert_eq!(view.closed[0].record.id, 20);
        assert_eq!(view.closed[0].record.upload_bytes, 999);
        assert_eq!(view.closed[0].record.download_bytes, 8888);
    }

    // 若连接未出现在 closed_connections 中但从活跃列表消失，差集兜底仍将其归档。
    apply_snapshot_to_state(&mut lock_state(&state), Vec::new(), Vec::new());
    {
        let view = lock_state(&state);
        assert_eq!(view.closed.len(), 3);
        assert_eq!(view.closed[0].record.id, 30);
    }
}

#[test]
fn monotonic_session_watermark_blocks_late_snapshots_and_allows_same_session_after_core_change() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let (fixture, core_state) = publish_test_core(20481);
    let state = new_state();
    lock_state(&state).core_state = core_state;

    // 会话 10 收到快照，然后收到 SessionEnded(10)。
    assert!(super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::Snapshot {
            helper_session_id: 10,
            core_state,
            snapshot: snapshot(vec![entry(1, "s10.example", 10, 20)]),
        },
    ));
    assert!(super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::SessionEnded {
            helper_session_id: 10,
        },
    ));
    assert_eq!(lock_state(&state).min_helper_session_id, 11);

    // 迟到的旧会话 10 快照必须被丢弃，不得恢复活跃连接。
    assert!(!super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::Snapshot {
            helper_session_id: 10,
            core_state,
            snapshot: snapshot(vec![entry(1, "late-s10.example", 99, 99)]),
        },
    ));
    assert!(lock_state(&state).active_by_id.is_empty());

    // 新会话 11 正常接收；即使 clear_runtime 或核心修订变更，下界水位也不归零，且同会话 11 仍可继续接收。
    assert!(super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::Snapshot {
            helper_session_id: 11,
            core_state,
            snapshot: snapshot(vec![entry(2, "s11.example", 30, 40)]),
        },
    ));
    let (token_before, _, captured_session) = super::begin_operation(&state, Some(2)).unwrap();
    assert_eq!(captured_session, 11);
    assert!(lock_state(&state).busy);

    // 会话切换归档时推进 operation_token 并复位 busy。
    super::archive_active_on_session_switch(&mut lock_state(&state));
    assert!(!lock_state(&state).busy);
    assert_ne!(lock_state(&state).operation_token, token_before);

    clear_runtime(&state);
    assert_eq!(lock_state(&state).min_helper_session_id, 11);
    assert!(!super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::Snapshot {
            helper_session_id: 10,
            core_state,
            snapshot: snapshot(vec![entry(1, "late-after-clear.example", 1, 1)]),
        },
    ));
    assert!(super::apply_tracker_event(
        &state,
        core_state,
        TrackerEvent::Snapshot {
            helper_session_id: 11,
            core_state,
            snapshot: snapshot(vec![entry(3, "s11-after-clear.example", 50, 60)]),
        },
    ));
    assert_eq!(
        lock_state(&state).active_by_id[&3].host,
        "s11-after-clear.example"
    );

    let _ = fixture;
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, core_state.generation.wrapping_add(1), 0);
}
