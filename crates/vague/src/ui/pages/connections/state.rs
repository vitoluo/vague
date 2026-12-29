// 连接页状态机：活跃/已关闭列表、单调会话水位与操作状态转移。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;
use vague_ipc::ConnectionSnapshot;

use super::projection::cycle_sort;
use crate::consts::MAX_CONNECTION_HISTORY;
use crate::event::CoreState;
use crate::service::TrackerEvent;
use crate::ui::bridge::{self, StreamRecorder};

#[derive(Debug, Clone)]
pub(crate) struct ClosedConnection {
    pub(crate) history_id: u64,
    pub(crate) record: Arc<ConnectionSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionTab {
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortColumn {
    Host,
    DownloadRate,
    UploadRate,
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortDirection {
    Desc,
    Asc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SortState {
    pub(crate) column: Option<SortColumn>,
    pub(crate) direction: SortDirection,
}

impl Default for SortState {
    fn default() -> Self {
        Self {
            column: None,
            direction: SortDirection::Desc,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ConnectionsViewState {
    pub(crate) core_state: CoreState,
    pub(crate) helper_session_id: Option<u64>,
    pub(crate) min_helper_session_id: u64,
    pub(crate) active_by_id: HashMap<u64, Arc<ConnectionSnapshot>>,
    pub(crate) closed: VecDeque<ClosedConnection>,
    pub(crate) initialized: bool,
    pub(crate) selected_tab: ConnectionTab,
    pub(crate) query: String,
    pub(crate) sort: SortState,
    pub(crate) next_history_id: u64,
    pub(crate) busy: bool,
    pub(crate) operation_token: u64,
}

impl Default for ConnectionsViewState {
    fn default() -> Self {
        Self {
            core_state: CoreState::default(),
            helper_session_id: None,
            min_helper_session_id: 0,
            active_by_id: HashMap::new(),
            closed: VecDeque::new(),
            initialized: false,
            selected_tab: ConnectionTab::Active,
            query: String::new(),
            sort: SortState::default(),
            next_history_id: 1,
            busy: false,
            operation_token: 0,
        }
    }
}

pub(crate) type SharedConnectionsState = Arc<Mutex<ConnectionsViewState>>;
pub(crate) type ConnectionsRecorder = StreamRecorder<ConnectionsViewState>;

pub(crate) fn lock_state(state: &SharedConnectionsState) -> MutexGuard<'_, ConnectionsViewState> {
    bridge::lock_unpoisoned(state)
}

fn next_operation_token(state: &mut ConnectionsViewState) -> u64 {
    state.operation_token = state.operation_token.wrapping_add(1).max(1);
    state.operation_token
}

fn reset_connections_on_core_change(
    state: &SharedConnectionsState,
    next: CoreState,
    lifecycle_changed: bool,
) {
    let mut view = lock_state(state);
    view.active_by_id.clear();
    if lifecycle_changed {
        view.closed.clear();
    }
    view.helper_session_id = None;
    view.initialized = false;
    view.busy = false;
    view.core_state = next;
    next_operation_token(&mut view);
}

fn accepts_update(current_core_state: CoreState, event_core_state: CoreState) -> bool {
    current_core_state.accepts_revision(event_core_state.revision())
}

pub(crate) fn start_recorder(
    broadcast_rx: tokio::sync::broadcast::Receiver<Arc<TrackerEvent>>,
    core_state: watch::Receiver<CoreState>,
) -> ConnectionsRecorder {
    bridge::start_broadcast_stream_recorder(
        "连接追踪",
        ConnectionsViewState::default(),
        broadcast_rx,
        core_state,
        reset_connections_on_core_change,
        apply_tracker_event,
    )
}

fn push_closed_record(state: &mut ConnectionsViewState, record: Arc<ConnectionSnapshot>) {
    let history_id = state.next_history_id;
    state.next_history_id = state.next_history_id.wrapping_add(1).max(1);
    state
        .closed
        .push_front(ClosedConnection { history_id, record });
    while state.closed.len() > MAX_CONNECTION_HISTORY {
        state.closed.pop_back();
    }
}

fn archive_active_on_session_switch(state: &mut ConnectionsViewState) {
    let active = std::mem::take(&mut state.active_by_id);
    for (_, record) in active {
        push_closed_record(state, record);
    }
    state.initialized = false;
    state.busy = false;
    next_operation_token(state);
}

fn apply_snapshot_to_state(
    state: &mut ConnectionsViewState,
    connections: Vec<ConnectionSnapshot>,
    closed_connections: Vec<ConnectionSnapshot>,
) {
    let mut previous = std::mem::take(&mut state.active_by_id);
    let mut active_by_id = HashMap::with_capacity(connections.len());
    for entry in connections {
        previous.remove(&entry.id);
        active_by_id.insert(entry.id, Arc::new(entry));
    }
    for closed in closed_connections {
        if active_by_id.contains_key(&closed.id) {
            continue;
        }
        previous.remove(&closed.id);
        push_closed_record(state, Arc::new(closed));
    }
    if state.initialized {
        for (_, record) in previous {
            push_closed_record(state, record);
        }
    }
    state.active_by_id = active_by_id;
    state.initialized = true;
}

pub(crate) fn apply_tracker_event(
    state: &SharedConnectionsState,
    current_core_state: CoreState,
    event: Arc<TrackerEvent>,
) -> bool {
    match event.as_ref() {
        TrackerEvent::SessionEnded { helper_session_id } => {
            let mut view = lock_state(state);
            view.min_helper_session_id = view
                .min_helper_session_id
                .max(helper_session_id.saturating_add(1));
            if view.helper_session_id != Some(*helper_session_id) {
                return false;
            }
            archive_active_on_session_switch(&mut view);
            view.helper_session_id = None;
            true
        }
        TrackerEvent::Snapshot {
            helper_session_id,
            core_state: event_core_state,
            snapshot,
        } => {
            if !accepts_update(current_core_state, *event_core_state) {
                return false;
            }
            let mut view = lock_state(state);
            if view.core_state != current_core_state || *helper_session_id < view.min_helper_session_id
            {
                return false;
            }
            if view
                .helper_session_id
                .is_some_and(|prev| prev != *helper_session_id)
            {
                archive_active_on_session_switch(&mut view);
            }
            view.min_helper_session_id = view.min_helper_session_id.max(*helper_session_id);
            view.helper_session_id = Some(*helper_session_id);
            apply_snapshot_to_state(
                &mut view,
                snapshot.connections.clone(),
                snapshot.closed_connections.clone(),
            );
            true
        }
    }
}

pub(crate) fn select_tab(state: &SharedConnectionsState, tab: ConnectionTab) {
    lock_state(state).selected_tab = tab;
}

pub(crate) fn set_query(state: &SharedConnectionsState, query: String) {
    lock_state(state).query = query;
}

pub(crate) fn sort_by_column(state: &SharedConnectionsState, column: SortColumn) {
    let mut view = lock_state(state);
    view.sort = cycle_sort(view.sort, column);
}

pub(crate) fn remove_history_local(state: &SharedConnectionsState, identity: &str) -> bool {
    let Some(history_id) = identity
        .strip_prefix("history-")
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return false;
    };
    let mut view = lock_state(state);
    if view.busy {
        return false;
    }
    let Some(index) = view
        .closed
        .iter()
        .position(|closed| closed.history_id == history_id)
    else {
        return false;
    };
    view.closed.remove(index);
    true
}

pub(crate) fn clear_history_local(state: &SharedConnectionsState) -> bool {
    let mut view = lock_state(state);
    if view.busy || view.closed.is_empty() {
        return false;
    }
    view.closed.clear();
    true
}

pub(crate) fn begin_operation(
    state: &SharedConnectionsState,
    required_active_id: Option<u64>,
) -> Option<(u64, CoreState, u64)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = lock_state(state);
    if view.busy || view.core_state != core_state {
        return None;
    }
    let session_id = view.helper_session_id?;
    if let Some(id) = required_active_id
        && !view.active_by_id.contains_key(&id)
    {
        return None;
    }
    let token = next_operation_token(&mut view);
    view.busy = true;
    Some((token, core_state, session_id))
}

pub(crate) fn finish_operation_state(
    state: &SharedConnectionsState,
    token: u64,
    core_state: CoreState,
    result: Result<String, String>,
) -> Option<(String, bool)> {
    let mut view = lock_state(state);
    if view.operation_token != token || !core_state.is_current() {
        return None;
    }
    view.busy = false;
    match result {
        Ok(message) => Some((message, true)),
        Err(message) => Some((message, false)),
    }
}
