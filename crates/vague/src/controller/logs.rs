use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};
use tokio::sync::{mpsc, watch};

use crate::clash::api::LogLine;
use crate::clash::stream::LogUpdate;
use crate::consts::MAX_LOG_RECORDS;
use crate::event::CoreState;
use crate::{LogRow, LogsModel, MainWindow};

pub type SharedLogsState = Arc<Mutex<LogsViewState>>;

pub(crate) fn bind_callbacks(window: &MainWindow, state: SharedLogsState) {
    let weak = window.as_weak();
    window.global::<LogsModel>().on_select_tab({
        let weak = weak.clone();
        let state = state.clone();
        move |index| {
            set_tab(&state, index);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<LogsModel>().on_select_all_level({
        let weak = weak.clone();
        let state = state.clone();
        move |index| {
            set_all_level(&state, index);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<LogsModel>().on_search_changed({
        let weak = weak.clone();
        let state = state.clone();
        move |query| {
            set_query(&state, query.into());
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<LogsModel>().on_toggle_pause({
        let weak = weak.clone();
        let state = state.clone();
        move || {
            toggle_pause(&state);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<LogsModel>().on_clear({
        let weak = weak.clone();
        move || {
            clear(&state);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warning,
    Info,
    Debug,
}

impl LogLevel {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    pub fn severity(self) -> u8 {
        match self {
            Self::Debug => 0,
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warning => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    pub fn index(self) -> i32 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Info => 2,
            Self::Debug => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub sequence: u64,
    pub time: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTab {
    All,
    Error,
    Warning,
    Info,
    Debug,
}

impl LogTab {
    fn exact_level(self) -> Option<LogLevel> {
        match self {
            Self::All => None,
            Self::Error => Some(LogLevel::Error),
            Self::Warning => Some(LogLevel::Warning),
            Self::Info => Some(LogLevel::Info),
            Self::Debug => Some(LogLevel::Debug),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogsViewState {
    records: VecDeque<LogRecord>,
    core_state: CoreState,
    pub selected_tab: LogTab,
    pub all_level: LogLevel,
    pub query: String,
    query_lowercase: String,
    pub auto_scroll: bool,
    next_sequence: u64,
    filter_revision: u64,
    ui_projection: LogsUiProjectionState,
}

#[derive(Debug, Clone, Default)]
struct LogsUiProjectionState {
    last_sequence: Option<u64>,
    filter_revision: u64,
    visible_sequences: VecDeque<u64>,
}

pub type LogsRecorder = crate::controller::common::ui::StreamRecorder<LogsViewState>;

fn lock_state(state: &SharedLogsState) -> MutexGuard<'_, LogsViewState> {
    crate::controller::common::ui::lock_unpoisoned(state)
}

fn accepts_update(state: CoreState, update: &LogUpdate) -> bool {
    state.running
        && state.revision() == (update.core_generation, update.config_version)
        && state.is_current()
}

fn append_current_update(
    state: &SharedLogsState,
    core_state: CoreState,
    update: LogUpdate,
) -> bool {
    if !accepts_update(core_state, &update) {
        return false;
    }
    let mut view = lock_state(state);
    if view.core_state != core_state || !core_state.is_current() {
        return false;
    }
    view.append_line(update.line)
}

pub fn start_recorder(
    receiver: mpsc::Receiver<LogUpdate>,
    core_state: watch::Receiver<CoreState>,
) -> LogsRecorder {
    crate::controller::common::ui::start_stream_recorder(
        LogsViewState::default(),
        receiver,
        core_state,
        Some(std::time::Duration::from_millis(50)),
        |state, next, lifecycle_changed| {
            if lifecycle_changed {
                clear_runtime(state);
            }
            lock_state(state).core_state = next;
        },
        append_current_update,
    )
}

pub fn tab_from_index(index: i32) -> Option<LogTab> {
    match index {
        0 => Some(LogTab::All),
        1 => Some(LogTab::Error),
        2 => Some(LogTab::Warning),
        3 => Some(LogTab::Info),
        4 => Some(LogTab::Debug),
        _ => None,
    }
}

pub fn level_from_index(index: i32) -> Option<LogLevel> {
    match index {
        0 => Some(LogLevel::Error),
        1 => Some(LogLevel::Warning),
        2 => Some(LogLevel::Info),
        3 => Some(LogLevel::Debug),
        _ => None,
    }
}

pub fn set_tab(state: &SharedLogsState, index: i32) {
    if let Some(tab) = tab_from_index(index) {
        lock_state(state).set_tab(tab);
    }
}

pub fn set_all_level(state: &SharedLogsState, index: i32) {
    if let Some(level) = level_from_index(index) {
        lock_state(state).set_all_level(level);
    }
}

pub fn set_query(state: &SharedLogsState, query: String) {
    lock_state(state).set_query(query);
}

pub fn toggle_pause(state: &SharedLogsState) {
    lock_state(state).toggle_pause();
}

pub fn clear(state: &SharedLogsState) {
    lock_state(state).clear();
}

/// 清空核心运行期间的日志数据。
pub fn clear_runtime(state: &SharedLogsState) {
    clear(state);
}

fn project_row(record: &LogRecord) -> LogRow {
    LogRow {
        time: record.time.clone().into(),
        level: record.level.label().into(),
        message: record.message.clone().into(),
        level_index: record.level.index(),
    }
}

fn tab_index(tab: LogTab) -> i32 {
    match tab {
        LogTab::All => 0,
        LogTab::Error => 1,
        LogTab::Warning => 2,
        LogTab::Info => 3,
        LogTab::Debug => 4,
    }
}

pub fn sync_ui(window: &MainWindow, state: &SharedLogsState) {
    let model = window.global::<LogsModel>();
    let current_rows = model.get_rows();
    if current_rows
        .as_any()
        .downcast_ref::<VecModel<LogRow>>()
        .is_none()
    {
        model.set_rows(ModelRc::new(VecModel::default()));
    }
    let rows = model.get_rows();
    let rows = rows
        .as_any()
        .downcast_ref::<VecModel<LogRow>>()
        .expect("日志模型必须是 VecModel");
    let mut state = lock_state(state);
    if !state.core_state.is_current() {
        return;
    }
    sync_projection(rows, &mut state);
    model.set_selected_tab(tab_index(state.selected_tab));
    model.set_all_level_index(state.all_level.index());
    model.set_query(state.query.clone().into());
    model.set_paused(state.paused());
}

fn sync_projection(model: &VecModel<LogRow>, state: &mut LogsViewState) {
    let oldest = state.records.front().map(|record| record.sequence);
    let newest = state.records.back().map(|record| record.sequence);
    let projection_invalid = state.ui_projection.filter_revision != state.filter_revision
        || state.ui_projection.visible_sequences.len() != model.row_count()
        || matches!(
            (state.ui_projection.last_sequence, newest),
            (Some(last), Some(current)) if current < last
        );

    if projection_invalid {
        let (sequences, rows): (VecDeque<u64>, Vec<LogRow>) = state
            .records
            .iter()
            .filter(|record| state.matches_record(record))
            .map(|record| (record.sequence, project_row(record)))
            .unzip();
        crate::controller::common::ui::sync_vec_model_in_place(model, rows);
        state.ui_projection.visible_sequences = sequences;
        state.ui_projection.last_sequence = newest;
        state.ui_projection.filter_revision = state.filter_revision;
        return;
    }

    if let Some(oldest) = oldest {
        while state
            .ui_projection
            .visible_sequences
            .front()
            .is_some_and(|sequence| *sequence < oldest)
        {
            state.ui_projection.visible_sequences.pop_front();
            model.remove(0);
        }
    }

    let last_sequence = state.ui_projection.last_sequence.unwrap_or(0);
    for record in state
        .records
        .iter()
        .filter(|record| record.sequence > last_sequence)
    {
        if state.matches_record(record) {
            model.push(project_row(record));
            state
                .ui_projection
                .visible_sequences
                .push_back(record.sequence);
        }
    }
    state.ui_projection.last_sequence = newest.or(state.ui_projection.last_sequence);
}

pub fn attach_ui(recorder: &LogsRecorder, weak: Weak<MainWindow>) {
    crate::controller::common::ui::attach_recorder_page(recorder, weak, 5, sync_ui);
}

impl Default for LogsViewState {
    fn default() -> Self {
        Self {
            records: VecDeque::new(),
            core_state: CoreState::default(),
            selected_tab: LogTab::All,
            all_level: LogLevel::Info,
            query: String::new(),
            query_lowercase: String::new(),
            auto_scroll: true,
            next_sequence: 1,
            filter_revision: 1,
            ui_projection: LogsUiProjectionState::default(),
        }
    }
}

impl LogsViewState {
    pub fn append_line(&mut self, line: LogLine) -> bool {
        let Some(level) = LogLevel::parse(&line.level) else {
            crate::log::error(format_args!("忽略未知日志级别: {}", line.level));
            return false;
        };

        let message = line.message;
        let record = LogRecord {
            sequence: self.next_sequence,
            time: line.time,
            level,
            message,
        };
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        self.records.push_back(record);
        while self.records.len() > MAX_LOG_RECORDS {
            self.records.pop_front();
        }
        true
    }

    pub fn set_tab(&mut self, tab: LogTab) {
        if self.selected_tab != tab {
            self.selected_tab = tab;
            self.bump_filter_revision();
        }
    }

    pub fn set_all_level(&mut self, level: LogLevel) {
        if self.all_level != level {
            self.all_level = level;
            self.bump_filter_revision();
        }
    }

    pub fn set_query(&mut self, query: String) {
        if self.query != query {
            self.query_lowercase = query.to_lowercase();
            self.query = query;
            self.bump_filter_revision();
        }
    }

    pub fn toggle_pause(&mut self) {
        self.auto_scroll = !self.auto_scroll;
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.bump_filter_revision();
    }

    pub fn paused(&self) -> bool {
        !self.auto_scroll
    }

    fn matches_level(&self, record: &LogRecord) -> bool {
        match self.selected_tab.exact_level() {
            Some(level) => record.level == level,
            None => record.level.severity() >= self.all_level.severity(),
        }
    }

    fn matches_query(record: &LogRecord, query: &str) -> bool {
        query.is_empty() || record.message.to_lowercase().contains(query)
    }

    fn matches_record(&self, record: &LogRecord) -> bool {
        self.matches_level(record) && Self::matches_query(record, &self.query_lowercase)
    }

    fn bump_filter_revision(&mut self) {
        self.filter_revision = self.filter_revision.wrapping_add(1).max(1);
    }
}

#[cfg(test)]
#[path = "logs_test.rs"]
mod tests;
