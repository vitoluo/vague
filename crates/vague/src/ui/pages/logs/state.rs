// 日志页状态机：分级过滤、关键字搜索、自动滚动暂停与 50ms 防抖记录器。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::clash::api::LogLine;
use crate::clash::stream::LogUpdate;
use crate::consts::MAX_LOG_RECORDS;
use crate::event::CoreState;
use crate::ui::bridge::{self, StreamRecorder};

pub(crate) type SharedLogsState = Arc<Mutex<LogsViewState>>;
pub(crate) type LogsRecorder = StreamRecorder<LogsViewState>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogLevel {
    Error,
    Warning,
    Info,
    Debug,
}

impl LogLevel {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    pub(crate) fn severity(self) -> u8 {
        match self {
            Self::Debug => 0,
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warning => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogRecord {
    pub(crate) sequence: u64,
    pub(crate) time: String,
    pub(crate) level: LogLevel,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogTab {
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
pub(crate) struct LogsViewState {
    pub(crate) records: VecDeque<Arc<LogRecord>>,
    pub(crate) core_state: CoreState,
    pub(crate) selected_tab: LogTab,
    pub(crate) all_level: LogLevel,
    pub(crate) query: String,
    query_lowercase: String,
    next_sequence: u64,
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
            next_sequence: 1,
        }
    }
}

pub(crate) fn lock_state(state: &SharedLogsState) -> MutexGuard<'_, LogsViewState> {
    bridge::lock_unpoisoned(state)
}

fn accepts_update(state: CoreState, update: &LogUpdate) -> bool {
    state.accepts_revision((update.core_generation, update.config_version))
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
    if view.core_state != core_state {
        return false;
    }
    view.append_line(update.line)
}

pub(crate) fn start_recorder(
    receiver: mpsc::Receiver<LogUpdate>,
    core_state: watch::Receiver<CoreState>,
) -> LogsRecorder {
    bridge::start_stream_recorder(
        LogsViewState::default(),
        receiver,
        core_state,
        Some(Duration::from_millis(50)),
        |state, next, lifecycle_changed| {
            let mut view = lock_state(state);
            if lifecycle_changed {
                view.clear();
            }
            view.core_state = next;
        },
        append_current_update,
    )
}

pub(crate) fn set_tab(state: &SharedLogsState, tab: LogTab) {
    lock_state(state).selected_tab = tab;
}

pub(crate) fn set_all_level(state: &SharedLogsState, level: LogLevel) {
    lock_state(state).all_level = level;
}

pub(crate) fn set_query(state: &SharedLogsState, query: String) {
    lock_state(state).set_query(query);
}

pub(crate) fn clear(state: &SharedLogsState) {
    lock_state(state).clear();
}

impl LogsViewState {
    pub(crate) fn append_line(&mut self, line: LogLine) -> bool {
        let Some(level) = LogLevel::parse(&line.level) else {
            crate::log::error(format_args!("忽略未知日志级别: {}", line.level));
            return false;
        };
        let record = Arc::new(LogRecord {
            sequence: self.next_sequence,
            time: line.time,
            level,
            message: line.message,
        });
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        self.records.push_back(record);
        while self.records.len() > MAX_LOG_RECORDS {
            self.records.pop_front();
        }
        true
    }

    pub(crate) fn set_query(&mut self, query: String) {
        if self.query != query {
            self.query_lowercase = query.to_lowercase();
            self.query = query;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.records.clear();
    }

    pub(crate) fn visible_records(&self) -> Vec<Arc<LogRecord>> {
        self.records
            .iter()
            .filter(|record| self.matches_record(record))
            .cloned()
            .collect()
    }

    fn matches_level(&self, record: &LogRecord) -> bool {
        match self.selected_tab.exact_level() {
            Some(level) => record.level == level,
            None => record.level.severity() >= self.all_level.severity(),
        }
    }

    fn matches_record(&self, record: &LogRecord) -> bool {
        self.matches_level(record)
            && (self.query_lowercase.is_empty()
                || record.message.to_lowercase().contains(&self.query_lowercase))
    }
}
