use std::thread;
use std::time::{Duration, Instant};

use super::{
    LogLevel, LogRecord, LogTab, LogsViewState, MAX_LOG_RECORDS, SharedLogsState, clear_runtime,
    lock_state, project_row, start_recorder, sync_projection,
};
use crate::LogRow;
use crate::clash::api::LogLine;
use crate::clash::stream::LogUpdate;
use crate::event::CoreState;
use slint::{Model, ModelRc, VecModel};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

fn new_state() -> SharedLogsState {
    Arc::new(Mutex::new(LogsViewState::default()))
}

fn read_state(state: &SharedLogsState) -> LogsViewState {
    lock_state(state).clone()
}

fn project_rows(state: &LogsViewState) -> Vec<LogRow> {
    state
        .visible_records()
        .into_iter()
        .map(project_row)
        .collect()
}

impl LogsViewState {
    pub fn records(&self) -> &VecDeque<LogRecord> {
        &self.records
    }

    pub fn visible_records(&self) -> Vec<&LogRecord> {
        self.records()
            .iter()
            .filter(|record| {
                self.matches_level(record) && Self::matches_query(record, &self.query_lowercase)
            })
            .collect()
    }
}

fn line(sequence: u64, level: &str, message: &str) -> LogLine {
    LogLine {
        time: format!("08:00:{sequence:02}"),
        level: level.to_string(),
        message: message.to_string(),
    }
}

fn update(sequence: u64, level: &str, message: &str) -> LogUpdate {
    LogUpdate {
        core_generation: 1,
        config_version: 1,
        line: line(sequence, level, message),
    }
}

fn running_core_state(
    port: u16,
) -> (
    crate::clash::core::ControllerSnapshot,
    tokio::sync::watch::Sender<CoreState>,
    tokio::sync::watch::Receiver<CoreState>,
) {
    let snapshot = crate::clash::core::ControllerSnapshot::test_fixture(port, "log-test-secret");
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
    let (sender, receiver) = tokio::sync::watch::channel(core_state);
    (snapshot, sender, receiver)
}

fn clear_core_fixture(generation: u64) {
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, generation.wrapping_add(1), 0);
}

fn sample_state() -> LogsViewState {
    let mut state = LogsViewState::default();
    assert!(state.append_line(line(1, "debug", "debug message")));
    assert!(state.append_line(line(2, "info", "Info message")));
    assert!(state.append_line(line(3, "warn", "warning message")));
    assert!(state.append_line(line(4, "error", "ERROR message")));
    state
}

#[test]
fn filters_by_tab_and_all_level_severity_preserving_selection() {
    let mut state = sample_state();
    assert_eq!(state.selected_tab, LogTab::All);
    assert_eq!(state.all_level, LogLevel::Info);
    assert_eq!(state.visible_records().len(), 3);

    for (level, expected_len) in [
        (LogLevel::Error, 1),
        (LogLevel::Warning, 2),
        (LogLevel::Info, 3),
        (LogLevel::Debug, 4),
    ] {
        state.set_all_level(level);
        assert_eq!(state.visible_records().len(), expected_len);
    }

    state.set_all_level(LogLevel::Warning);
    for (tab, expected) in [
        (LogTab::Error, LogLevel::Error),
        (LogTab::Warning, LogLevel::Warning),
        (LogTab::Info, LogLevel::Info),
        (LogTab::Debug, LogLevel::Debug),
    ] {
        state.set_tab(tab);
        let records = state.visible_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].level, expected);
    }

    state.set_tab(LogTab::All);
    assert_eq!(state.all_level, LogLevel::Warning);
    assert_eq!(state.visible_records().len(), 2);
}

#[test]
fn search_matches_message_ascii_and_unicode_case_insensitively() {
    let mut state = sample_state();
    state.set_query("INFO MESSAGE".to_string());
    assert_eq!(state.visible_records().len(), 1);
    assert_eq!(state.visible_records()[0].level, LogLevel::Info);
    state.set_query("08:00".to_string());
    assert!(state.visible_records().is_empty());

    let mut unicode_state = LogsViewState::default();
    assert!(unicode_state.append_line(line(1, "info", "Connection 中文")));
    assert!(unicode_state.append_line(line(2, "info", "ПРИВЕТ 中文")));
    unicode_state.set_query("connection 中文".to_string());
    assert_eq!(unicode_state.visible_records()[0].sequence, 1);
    unicode_state.set_query("привет 中文".to_string());
    assert_eq!(unicode_state.visible_records()[0].sequence, 2);
}

#[test]
fn keeps_latest_1000_records_in_sequence_order() {
    let mut state = LogsViewState::default();
    for index in 1..=1001 {
        assert!(state.append_line(line(index, "debug", "message")));
    }
    assert_eq!(state.records().len(), MAX_LOG_RECORDS);
    assert_eq!(state.records().front().unwrap().sequence, 2);
    assert_eq!(state.records().back().unwrap().sequence, 1001);
}

#[test]
fn continues_receiving_after_clear() {
    let mut state = sample_state();
    state.clear();
    assert!(state.records().is_empty());
    assert!(state.append_line(line(5, "info", "after clear")));
    assert_eq!(state.records().len(), 1);
    assert_eq!(state.records().front().unwrap().sequence, 5);
}

#[test]
fn clear_runtime_clears_shared_records() {
    let state = new_state();
    {
        let mut view = state.lock().unwrap();
        assert!(view.append_line(line(1, "info", "核心日志")));
    }

    clear_runtime(&state);

    assert!(read_state(&state).records().is_empty());
}

#[test]
fn normalize_warning_and_reject_unknown_level() {
    let mut state = LogsViewState::default();
    assert!(state.append_line(line(1, "warning", "one")));
    assert!(state.append_line(line(2, "warn", "two")));
    assert!(!state.append_line(line(3, "silent", "three")));
    assert_eq!(state.records().len(), 2);
    assert!(
        state
            .records()
            .iter()
            .all(|record| record.level == LogLevel::Warning)
    );
}

#[test]
fn preserves_dropdown_state_after_leaving_all() {
    let mut state = sample_state();
    state.set_all_level(LogLevel::Warning);
    state.set_tab(LogTab::Error);
    assert_eq!(state.visible_records().len(), 1);
    state.set_tab(LogTab::All);
    assert_eq!(state.all_level, LogLevel::Warning);
    assert_eq!(state.visible_records().len(), 2);
}

#[test]
fn projection_exports_only_time_level_and_full_message() {
    let mut state = sample_state();
    state.set_all_level(LogLevel::Debug);
    let rows = project_rows(&state);
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].time.to_string(), "08:00:01");
    assert_eq!(rows[0].level.to_string(), "DEBUG");
    assert_eq!(rows[0].message.to_string(), "debug message");
    assert_eq!(rows[0].level_index, 3);
}

#[test]
fn incremental_projection_reuses_model_and_rebuilds_only_after_filter_change() {
    let mut state = LogsViewState::default();
    state.set_all_level(LogLevel::Debug);
    let rows = Rc::new(VecModel::default());
    let identity = ModelRc::from(rows.clone());
    assert!(state.append_line(line(1, "info", "first")));
    sync_projection(&rows, &mut state);
    assert_eq!(rows.row_count(), 1);

    assert!(state.append_line(line(2, "debug", "second")));
    sync_projection(&rows, &mut state);
    assert_eq!(identity, ModelRc::from(rows.clone()));
    assert_eq!(rows.row_count(), 2);

    state.set_query("second".to_string());
    sync_projection(&rows, &mut state);
    assert_eq!(identity, ModelRc::from(rows.clone()));
    assert_eq!(rows.row_count(), 1);
    assert_eq!(rows.row_data(0).unwrap().message.as_str(), "second");
}

#[test]
fn recorder_batches_burst_notifications() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let (sender, receiver) = mpsc::channel(32);
    let (fixture, _core_sender, core_state) = running_core_state(20451);
    let recorder = start_recorder(receiver, core_state);
    let notifications = Arc::new(AtomicUsize::new(0));
    let count = notifications.clone();
    recorder.set_notifier(Arc::new(move || {
        count.fetch_add(1, Ordering::AcqRel);
    }));
    for sequence in 1..=20 {
        crate::runtime::block(sender.send(update(sequence, "debug", "burst"))).unwrap();
    }
    thread::sleep(Duration::from_millis(150));
    assert_eq!(notifications.load(Ordering::Acquire), 1);
    drop(sender);
    clear_core_fixture(fixture.core_generation());
}

#[test]
fn recorder_initializes_before_receive_and_consumes_bounded_queue() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let (sender, receiver) = mpsc::channel(1);
    let (fixture, _core_sender, core_state) = running_core_state(20453);
    let recorder = start_recorder(receiver, core_state);
    let state = recorder.state();
    for sequence in 1..=20 {
        crate::runtime::block(sender.send(update(
            sequence,
            "debug",
            &format!("message-{sequence}"),
        )))
        .unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if read_state(&state)
            .records()
            .back()
            .map(|record| record.message == "message-20")
            .unwrap_or(false)
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        read_state(&state).records().back().unwrap().message,
        "message-20"
    );
    drop(sender);
    clear_core_fixture(fixture.core_generation());
}

#[test]
fn recorder_rejects_old_config_revision_and_preserves_same_core_history() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let (sender, receiver) = mpsc::channel(8);
    let (fixture, core_sender, core_state) = running_core_state(20455);
    let recorder = start_recorder(receiver, core_state);
    let state = recorder.state();

    crate::runtime::block(sender.send(update(1, "info", "已接受的历史日志"))).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if read_state(&state)
            .records()
            .back()
            .is_some_and(|record| record.message == "已接受的历史日志")
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(read_state(&state).records().len(), 1);

    crate::clash::core::mark_snapshot_applying(&fixture).unwrap();
    crate::clash::core::advance_config_version(&fixture, fixture.candidate().clone()).unwrap();
    let current = crate::clash::core::get_controller_snapshot()
        .unwrap()
        .unwrap();
    let current_state = CoreState {
        running: true,
        generation: current.core_generation(),
        config_version: current.config_version(),
    };
    core_sender.send_replace(current_state);
    crate::runtime::block(sender.send(update(2, "info", "旧修订迟到日志"))).unwrap();
    crate::runtime::block(sender.send(LogUpdate {
        core_generation: current_state.generation,
        config_version: current_state.config_version,
        line: line(3, "info", "新修订日志"),
    }))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if read_state(&state)
            .records()
            .back()
            .is_some_and(|record| record.message == "新修订日志")
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let records = read_state(&state).records().clone();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].message, "已接受的历史日志");
    assert_eq!(records[1].message, "新修订日志");

    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    let stopped = CoreState {
        running: false,
        generation: current_state.generation.wrapping_add(1),
        config_version: 0,
    };
    crate::event::publish_core_state(stopped.running, stopped.generation, stopped.config_version);
    core_sender.send_replace(stopped);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if read_state(&state).records().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(read_state(&state).records().is_empty());
    drop(sender);
    clear_core_fixture(stopped.generation);
}

#[test]
fn state_is_independent_and_projects_cached_items_before_attach() {
    let state = new_state();
    {
        let mut state_guard = state.lock().unwrap();
        assert!(state_guard.append_line(line(1, "info", "窗口创建前")));
    }
    let rows = project_rows(&read_state(&state));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message.to_string(), "窗口创建前");
}
