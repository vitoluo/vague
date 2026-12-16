use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};
use tokio::sync::{mpsc, watch};
use vague_core::tracker::{ConnectionSnapshot, InboundType, NetworkType};

use crate::consts::MAX_CONNECTION_HISTORY;
use crate::controller::common::business::{self, TrackerEvent};
pub use crate::controller::common::ui::{format_bytes, format_rate};
use crate::event::CoreState;
use crate::{ConnectionDetailRow, ConnectionRow, ConnectionsModel, MainWindow};

#[derive(Debug, Clone)]
pub struct ClosedConnection {
    pub history_id: u64,
    pub record: Arc<ConnectionSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionTab {
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Host,
    DownloadRate,
    UploadRate,
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Desc,
    Asc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortState {
    pub column: Option<SortColumn>,
    pub direction: SortDirection,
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
pub struct ConnectionsViewState {
    pub core_state: CoreState,
    pub helper_session_id: Option<u64>,
    pub min_helper_session_id: u64,
    pub active_by_id: HashMap<u64, Arc<ConnectionSnapshot>>,
    pub closed: VecDeque<ClosedConnection>,
    pub initialized: bool,
    pub selected_tab: ConnectionTab,
    pub query: String,
    pub sort: SortState,
    pub next_history_id: u64,
    pub busy: bool,
    pub error: String,
    pub toast: String,
    pub detail_identity: Option<String>,
    pub operation_token: u64,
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
            error: String::new(),
            toast: String::new(),
            detail_identity: None,
            operation_token: 0,
        }
    }
}

pub type SharedConnectionsState = Arc<Mutex<ConnectionsViewState>>;

pub(crate) fn bind_callbacks(window: &MainWindow, state: SharedConnectionsState) {
    bind_view_callbacks(window, state.clone());
    bind_action_callbacks(window, state);
}

fn bind_view_callbacks(window: &MainWindow, state: SharedConnectionsState) {
    let weak = window.as_weak();
    window.global::<ConnectionsModel>().on_select_tab({
        let weak = weak.clone();
        let state = state.clone();
        move |tab| {
            select_tab(&state, tab);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<ConnectionsModel>().on_search_changed({
        let weak = weak.clone();
        let state = state.clone();
        move |query| {
            set_query(&state, query.into());
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<ConnectionsModel>().on_header_clicked({
        let weak = weak.clone();
        let state = state.clone();
        move |column| {
            sort_by_index(&state, column);
            if let Some(window) = weak.upgrade() {
                sync_ui(&window, &state);
            }
        }
    });
    window.global::<ConnectionsModel>().on_row_clicked({
        let weak = weak.clone();
        move |identity| {
            open_detail(&state, identity.into());
            if let Some(window) = weak.upgrade() {
                sync_detail_ui(&window, &state);
            }
        }
    });
}

fn bind_action_callbacks(window: &MainWindow, state: SharedConnectionsState) {
    let weak = window.as_weak();
    window.global::<ConnectionsModel>().on_row_action({
        let weak = weak.clone();
        let state = state.clone();
        move |identity| {
            let identity: String = identity.into();
            if identity.starts_with("history-") {
                remove_history(weak.clone(), state.clone(), identity);
            } else {
                close_connection_async(weak.clone(), state.clone(), identity);
            }
        }
    });
    window.global::<ConnectionsModel>().on_close_all({
        let weak = weak.clone();
        let state = state.clone();
        move || close_all_async(weak.clone(), state.clone())
    });
    window.global::<ConnectionsModel>().on_clear_history({
        let weak = weak.clone();
        let state = state.clone();
        move || clear_history(weak.clone(), state.clone())
    });
    window.global::<ConnectionsModel>().on_close_detail({
        let weak = weak.clone();
        move || {
            close_detail(&state);
            if let Some(window) = weak.upgrade() {
                sync_detail_ui(&window, &state);
            }
        }
    });
}

pub type ConnectionsRecorder = crate::controller::common::ui::StreamRecorder<ConnectionsViewState>;

fn lock_state(state: &SharedConnectionsState) -> MutexGuard<'_, ConnectionsViewState> {
    crate::controller::common::ui::lock_unpoisoned(state)
}

/// 清空核心运行期间的连接数据，并使未完成操作失效。
pub fn clear_runtime(state: &SharedConnectionsState) {
    let mut state = lock_state(state);
    state.active_by_id.clear();
    state.closed.clear();
    state.helper_session_id = None;
    state.initialized = false;
    state.busy = false;
    state.error.clear();
    state.toast.clear();
    state.detail_identity = None;
    next_operation_token(&mut state);
}

fn reset_connections_on_core_change(
    state: &SharedConnectionsState,
    next: CoreState,
    lifecycle_changed: bool,
) {
    if lifecycle_changed {
        clear_runtime(state);
        lock_state(state).core_state = next;
    } else {
        let mut state = lock_state(state);
        state.active_by_id.clear();
        state.helper_session_id = None;
        state.initialized = false;
        state.busy = false;
        state.error.clear();
        state.toast.clear();
        state.detail_identity = None;
        state.core_state = next;
        next_operation_token(&mut state);
    }
}

fn accepts_update(current_core_state: CoreState, event_core_state: CoreState) -> bool {
    current_core_state.running
        && current_core_state.revision() == event_core_state.revision()
        && current_core_state.is_current()
}

pub(crate) fn start_recorder(
    receiver: mpsc::Receiver<TrackerEvent>,
    core_state: watch::Receiver<CoreState>,
) -> ConnectionsRecorder {
    crate::controller::common::ui::start_stream_recorder(
        ConnectionsViewState::default(),
        receiver,
        core_state,
        None,
        reset_connections_on_core_change,
        apply_tracker_event,
    )
}

#[derive(Clone)]
struct VisibleConnection {
    identity: String,
    record: Arc<ConnectionSnapshot>,
}

fn visible_connections(state: &ConnectionsViewState) -> Vec<VisibleConnection> {
    let mut visible = match state.selected_tab {
        ConnectionTab::Active => state
            .active_by_id
            .values()
            .cloned()
            .map(|record| VisibleConnection {
                identity: record.id.to_string(),
                record,
            })
            .collect::<Vec<_>>(),
        ConnectionTab::Closed => state
            .closed
            .iter()
            .map(|closed| VisibleConnection {
                identity: format!("history-{}", closed.history_id),
                record: closed.record.clone(),
            })
            .collect::<Vec<_>>(),
    };

    let query = state.query.to_ascii_lowercase();
    visible.retain(|item| matches_query_lowercase(&item.record, &query));
    visible.sort_by(|left, right| compare_visible(left, right, state.sort));
    visible
}

fn compare_visible(
    left: &VisibleConnection,
    right: &VisibleConnection,
    sort: SortState,
) -> Ordering {
    let value_order = match sort.column {
        None => right.record.start_time.cmp(&left.record.start_time),
        Some(SortColumn::Host) => {
            connection_host(&left.record).cmp(&connection_host(&right.record))
        }
        Some(SortColumn::DownloadRate) => {
            left.record.download_rate.cmp(&right.record.download_rate)
        }
        Some(SortColumn::UploadRate) => left.record.upload_rate.cmp(&right.record.upload_rate),
        Some(SortColumn::Download) => left.record.download_bytes.cmp(&right.record.download_bytes),
        Some(SortColumn::Upload) => left.record.upload_bytes.cmp(&right.record.upload_bytes),
    };
    let directed = if sort.column.is_some() && sort.direction == SortDirection::Asc {
        value_order
    } else if sort.column.is_some() {
        value_order.reverse()
    } else {
        value_order
    };
    if directed == Ordering::Equal {
        left.identity.cmp(&right.identity)
    } else {
        directed
    }
}

fn inbound_label(inbound: InboundType) -> &'static str {
    match inbound {
        InboundType::Http => "HTTP",
        InboundType::Tun => "TUN",
        InboundType::Internal => "内部",
    }
}

fn network_label(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Tcp => "TCP",
        NetworkType::Udp => "UDP",
    }
}

fn push_secondary_part(out: &mut String, part: &str) {
    if !out.is_empty() {
        out.push_str(" · ");
    }
    out.push_str(part);
}

fn secondary_text(record: &ConnectionSnapshot) -> String {
    let mut out = String::with_capacity(64);
    if let Some(process_name) = record.process_name.as_deref()
        && !process_name.is_empty()
    {
        push_secondary_part(&mut out, process_name);
    }
    push_secondary_part(&mut out, inbound_label(record.inbound_type));
    push_secondary_part(&mut out, network_label(record.network));
    if !record.outbound.is_empty() {
        push_secondary_part(&mut out, &record.outbound);
    }
    if !record.rule_type.is_empty() {
        if !out.is_empty() {
            out.push_str(" · ");
        }
        out.push_str(&record.rule_type);
        out.push_str(": ");
        out.push_str(if record.rule_payload.is_empty() {
            "-"
        } else {
            &record.rule_payload
        });
    }
    out
}

fn row_cells_values(record: &ConnectionSnapshot) -> [slint::SharedString; 5] {
    [
        connection_host(record).as_ref().into(),
        format_rate(record.download_rate as f64).into(),
        format_rate(record.upload_rate as f64).into(),
        format_bytes(record.download_bytes).into(),
        format_bytes(record.upload_bytes).into(),
    ]
}

fn build_connection_row(item: &VisibleConnection) -> ConnectionRow {
    ConnectionRow {
        id: item.identity.clone().into(),
        cells: ModelRc::new(VecModel::from(row_cells_values(&item.record).to_vec())),
        secondary_content: secondary_text(&item.record).into(),
    }
}

fn sync_visible_rows(model: &VecModel<ConnectionRow>, visible: Vec<VisibleConnection>) {
    let target_len = visible.len();
    let common_count = model.row_count().min(target_len);
    let mut iter = visible.into_iter();
    for (index, item) in (0..common_count).zip(iter.by_ref()) {
        let next_cells = row_cells_values(&item.record);
        let next_secondary: slint::SharedString = secondary_text(&item.record).into();
        let next_id: slint::SharedString = item.identity.into();
        if let Some(mut current) = model.row_data(index)
            && let Some(current_cells) = current
                .cells
                .as_any()
                .downcast_ref::<VecModel<slint::SharedString>>()
        {
            let cells_match_len = current_cells.row_count() == next_cells.len();
            if cells_match_len {
                for (cell_index, value) in next_cells.into_iter().enumerate() {
                    if current_cells.row_data(cell_index).as_ref() != Some(&value) {
                        current_cells.set_row_data(cell_index, value);
                    }
                }
            } else {
                crate::controller::common::ui::sync_vec_model_in_place(
                    current_cells,
                    next_cells.to_vec(),
                );
            }
            if current.id == next_id && current.secondary_content == next_secondary {
                continue;
            }
            current.id = next_id;
            current.secondary_content = next_secondary;
            model.set_row_data(index, current);
            continue;
        }
        model.set_row_data(
            index,
            ConnectionRow {
                id: next_id,
                cells: ModelRc::new(VecModel::from(row_cells_values(&item.record).to_vec())),
                secondary_content: next_secondary,
            },
        );
    }
    while model.row_count() > target_len {
        model.remove(model.row_count() - 1);
    }
    for item in iter {
        model.push(build_connection_row(&item));
    }
}

fn sort_column_index(column: Option<SortColumn>) -> i32 {
    match column {
        None => -1,
        Some(SortColumn::Host) => 0,
        Some(SortColumn::DownloadRate) => 1,
        Some(SortColumn::UploadRate) => 2,
        Some(SortColumn::Download) => 3,
        Some(SortColumn::Upload) => 4,
    }
}

fn sort_direction_value(sort: SortState) -> i32 {
    if sort.column.is_none() {
        0
    } else if sort.direction == SortDirection::Desc {
        1
    } else {
        -1
    }
}

fn record_for_identity<'a>(
    state: &'a ConnectionsViewState,
    identity: &str,
) -> Option<&'a ConnectionSnapshot> {
    if let Some(history_id) = identity.strip_prefix("history-") {
        let history_id = history_id.parse::<u64>().ok()?;
        state
            .closed
            .iter()
            .find(|closed| closed.history_id == history_id)
            .map(|closed| closed.record.as_ref())
    } else {
        let id = identity.parse::<u64>().ok()?;
        state.active_by_id.get(&id).map(Arc::as_ref)
    }
}

fn push_field(fields: &mut Vec<(String, String)>, label: &str, value: String) {
    fields.push((label.to_string(), value));
}

pub fn detail_fields(record: &ConnectionSnapshot) -> Vec<(String, String)> {
    let mut fields = Vec::with_capacity(18);
    push_field(&mut fields, "连接 ID", record.id.to_string());
    push_field(
        &mut fields,
        "入站类型",
        inbound_label(record.inbound_type).to_string(),
    );
    push_field(
        &mut fields,
        "网络协议",
        network_label(record.network).to_string(),
    );
    push_field(&mut fields, "目标主机", record.host.clone());
    push_field(
        &mut fields,
        "目标 IP",
        record
            .destination_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
    );
    push_field(&mut fields, "目标端口", record.destination_port.to_string());
    push_field(&mut fields, "源 IP", record.source_ip.to_string());
    push_field(&mut fields, "源端口", record.source_port.to_string());
    push_field(
        &mut fields,
        "进程名称",
        record.process_name.clone().unwrap_or_default(),
    );
    if let Some(process_path) = record.process_path.as_deref()
        && !process_path.is_empty()
    {
        push_field(&mut fields, "进程路径", process_path.to_string());
    }
    push_field(&mut fields, "匹配规则", record.rule_type.clone());
    push_field(&mut fields, "规则内容", record.rule_payload.clone());
    push_field(&mut fields, "出站目标", record.outbound.clone());
    push_field(&mut fields, "已上传", format_bytes(record.upload_bytes));
    push_field(&mut fields, "已下载", format_bytes(record.download_bytes));
    push_field(
        &mut fields,
        "上传速度",
        format_rate(record.upload_rate as f64),
    );
    push_field(
        &mut fields,
        "下载速度",
        format_rate(record.download_rate as f64),
    );
    push_field(&mut fields, "建立时间", record.start_time.clone());
    fields
}

pub fn select_tab(state: &SharedConnectionsState, tab: i32) {
    let mut state = lock_state(state);
    state.selected_tab = if tab == 1 {
        ConnectionTab::Closed
    } else {
        ConnectionTab::Active
    };
    state.detail_identity = None;
}

pub fn set_query(state: &SharedConnectionsState, query: String) {
    lock_state(state).query = query;
}

pub fn sort_by_index(state: &SharedConnectionsState, index: i32) {
    let Some(column) = (match index {
        0 => Some(SortColumn::Host),
        1 => Some(SortColumn::DownloadRate),
        2 => Some(SortColumn::UploadRate),
        3 => Some(SortColumn::Download),
        4 => Some(SortColumn::Upload),
        _ => None,
    }) else {
        return;
    };
    let mut state = lock_state(state);
    state.sort = cycle_sort(state.sort, column);
}

pub fn open_detail(state: &SharedConnectionsState, identity: String) {
    let mut state = lock_state(state);
    if record_for_identity(&state, &identity).is_some() {
        state.detail_identity = Some(identity);
    }
}

pub fn close_detail(state: &SharedConnectionsState) {
    lock_state(state).detail_identity = None;
}

fn next_operation_token(state: &mut ConnectionsViewState) -> u64 {
    state.operation_token = state.operation_token.wrapping_add(1).max(1);
    state.operation_token
}

fn begin_operation(
    state: &SharedConnectionsState,
    required_active_id: Option<u64>,
) -> Option<(u64, CoreState, u64)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut state = lock_state(state);
    if state.busy || state.core_state != core_state {
        return None;
    }
    let session_id = state.helper_session_id?;
    if let Some(id) = required_active_id
        && !state.active_by_id.contains_key(&id)
    {
        return None;
    }
    let token = next_operation_token(&mut state);
    state.busy = true;
    state.error.clear();
    Some((token, core_state, session_id))
}

fn sync_busy_ui(window: &MainWindow, state: &ConnectionsViewState) {
    if !state.core_state.is_current() {
        return;
    }
    let model = window.global::<ConnectionsModel>();
    model.set_busy(state.busy);
    model.set_error(state.error.clone().into());
}

/// 仅同步连接详情弹窗行数据与开关状态，避免触发表格全量重建。
pub fn sync_detail_ui(window: &MainWindow, state: &SharedConnectionsState) {
    let (core_state, detail_rows, detail_open) = {
        let state = lock_state(state);
        if !state.core_state.is_current() {
            return;
        }
        let detail_rows = state
            .detail_identity
            .as_deref()
            .and_then(|identity| record_for_identity(&state, identity))
            .map(detail_fields)
            .unwrap_or_default()
            .into_iter()
            .map(|(label, value)| ConnectionDetailRow {
                label: label.into(),
                value: value.into(),
            })
            .collect::<Vec<_>>();
        (
            state.core_state,
            detail_rows,
            state.detail_identity.is_some(),
        )
    };
    if !core_state.is_current() {
        return;
    }
    let model = window.global::<ConnectionsModel>();
    let current_detail_rows = model.get_detail_rows();
    if let Some(detail_model) = current_detail_rows
        .as_any()
        .downcast_ref::<VecModel<ConnectionDetailRow>>()
    {
        crate::controller::common::ui::sync_vec_model_in_place(detail_model, detail_rows);
    } else {
        model.set_detail_rows(ModelRc::new(VecModel::from(detail_rows)));
    }
    model.set_detail_open(detail_open);
}

fn finish_operation(
    weak: Weak<MainWindow>,
    state: SharedConnectionsState,
    token: u64,
    core_state: CoreState,
    result: Result<String, String>,
) {
    if let Err(message) = &result {
        crate::log::error(format_args!("{message}"));
    }
    crate::controller::common::ui::invoke_ui(&weak, "连接页 UI 回调失败", move |window| {
        let (message, variant) = {
            let mut view = lock_state(&state);
            if view.operation_token != token || !core_state.is_current() {
                return;
            }
            view.busy = false;
            let outcome = match result {
                Ok(message) => {
                    view.error.clear();
                    view.toast = message.clone();
                    (message, crate::ToastVariant::Success)
                }
                Err(message) => {
                    view.error = message.clone();
                    view.toast = message.clone();
                    (message, crate::ToastVariant::Error)
                }
            };
            sync_busy_ui(&window, &view);
            outcome
        };
        crate::controller::common::ui::show_toast(&window, &message, variant);
    });
}

pub fn close_connection_async(
    weak: Weak<MainWindow>,
    state: SharedConnectionsState,
    identity: String,
) {
    let Ok(id) = identity.parse::<u64>() else {
        return;
    };
    let Some((token, core_state, session_id)) = begin_operation(&state, Some(id)) else {
        return;
    };
    if let Some(window) = weak.upgrade() {
        sync_busy_ui(&window, &lock_state(&state));
    }
    let worker_state = state.clone();
    crate::runtime::spawn_task(async move {
        let result = business::close_connection(session_id, id)
            .await
            .map(|closed| {
                if closed {
                    "关闭连接请求已发送".to_string()
                } else {
                    "连接已关闭或不存在".to_string()
                }
            });
        finish_operation(weak, worker_state, token, core_state, result);
    });
}

pub fn close_all_async(weak: Weak<MainWindow>, state: SharedConnectionsState) {
    let Some((token, core_state, session_id)) = begin_operation(&state, None) else {
        return;
    };
    if let Some(window) = weak.upgrade() {
        sync_busy_ui(&window, &lock_state(&state));
    }
    let worker_state = state.clone();
    crate::runtime::spawn_task(async move {
        let result = business::close_all_connections(session_id)
            .await
            .map(|_| "关闭全部连接请求已发送".to_string());
        finish_operation(weak, worker_state, token, core_state, result);
    });
}

pub fn remove_history_local(state: &SharedConnectionsState, identity: &str) -> bool {
    let Some(history_id) = identity
        .strip_prefix("history-")
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return false;
    };
    let mut state = lock_state(state);
    if state.busy {
        return false;
    }
    let Some(index) = state
        .closed
        .iter()
        .position(|closed| closed.history_id == history_id)
    else {
        return false;
    };
    state.closed.remove(index);
    if state.detail_identity.as_deref() == Some(identity) {
        state.detail_identity = None;
    }
    true
}

pub fn clear_history_local(state: &SharedConnectionsState) -> bool {
    let mut state = lock_state(state);
    if state.busy || state.closed.is_empty() {
        return false;
    }
    state.closed.clear();
    if state
        .detail_identity
        .as_deref()
        .is_some_and(|identity| identity.starts_with("history-"))
    {
        state.detail_identity = None;
    }
    true
}

pub fn remove_history(weak: Weak<MainWindow>, state: SharedConnectionsState, identity: String) {
    if !remove_history_local(&state, &identity) {
        return;
    }
    if let Some(window) = weak.upgrade() {
        sync_ui(&window, &state);
        crate::controller::common::ui::show_toast(
            &window,
            "已移除历史连接",
            crate::ToastVariant::Success,
        );
    }
}

pub fn clear_history(weak: Weak<MainWindow>, state: SharedConnectionsState) {
    if !clear_history_local(&state) {
        return;
    }
    if let Some(window) = weak.upgrade() {
        sync_ui(&window, &state);
        crate::controller::common::ui::show_toast(
            &window,
            "已清空历史连接",
            crate::ToastVariant::Success,
        );
    }
}

pub fn sync_ui(window: &MainWindow, state: &SharedConnectionsState) {
    let (core_state, visible, selected_tab, query, sort, busy, error) = {
        let state = lock_state(state);
        if !state.core_state.is_current() {
            return;
        }
        (
            state.core_state,
            visible_connections(&state),
            state.selected_tab,
            state.query.clone(),
            state.sort,
            state.busy,
            state.error.clone(),
        )
    };
    if !core_state.is_current() {
        return;
    }
    let model = window.global::<ConnectionsModel>();
    let current_rows = model.get_rows();
    if let Some(rows_model) = current_rows
        .as_any()
        .downcast_ref::<VecModel<ConnectionRow>>()
    {
        sync_visible_rows(rows_model, visible);
    } else {
        let rows: Vec<ConnectionRow> = visible.iter().map(build_connection_row).collect();
        model.set_rows(ModelRc::new(VecModel::from(rows)));
    }
    model.set_tab(match selected_tab {
        ConnectionTab::Active => 0,
        ConnectionTab::Closed => 1,
    });
    model.set_query(query.into());
    model.set_sort_column(sort_column_index(sort.column));
    model.set_sort_direction(sort_direction_value(sort));
    model.set_busy(busy);
    model.set_error(error.into());
    sync_detail_ui(window, state);
}

pub fn attach_ui(recorder: &ConnectionsRecorder, weak: Weak<MainWindow>) {
    crate::controller::common::ui::attach_recorder_page(recorder, weak, 4, sync_ui);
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
    if state
        .detail_identity
        .as_deref()
        .is_some_and(|identity| !identity.starts_with("history-"))
    {
        state.detail_identity = None;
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

fn apply_tracker_event(
    state: &SharedConnectionsState,
    current_core_state: CoreState,
    event: TrackerEvent,
) -> bool {
    match event {
        TrackerEvent::SessionEnded { helper_session_id } => {
            let mut view = lock_state(state);
            view.min_helper_session_id = view
                .min_helper_session_id
                .max(helper_session_id.saturating_add(1));
            if view.helper_session_id != Some(helper_session_id) {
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
            if !accepts_update(current_core_state, event_core_state) {
                return false;
            }
            let mut view = lock_state(state);
            if view.core_state != current_core_state || !current_core_state.is_current() {
                return false;
            }
            if helper_session_id < view.min_helper_session_id {
                return false;
            }
            if view
                .helper_session_id
                .is_some_and(|prev| prev != helper_session_id)
            {
                archive_active_on_session_switch(&mut view);
            }
            view.min_helper_session_id = view.min_helper_session_id.max(helper_session_id);
            view.helper_session_id = Some(helper_session_id);
            apply_snapshot_to_state(&mut view, snapshot.connections, snapshot.closed_connections);
            true
        }
    }
}

pub fn connection_host(record: &ConnectionSnapshot) -> Cow<'_, str> {
    if !record.host.is_empty() {
        Cow::Borrowed(&record.host)
    } else if let Some(ip) = record.destination_ip {
        Cow::Owned(ip.to_string())
    } else {
        Cow::Borrowed("未知主机")
    }
}

pub fn cycle_sort(current: SortState, column: SortColumn) -> SortState {
    if current.column != Some(column) {
        return SortState {
            column: Some(column),
            direction: SortDirection::Desc,
        };
    }
    match current.direction {
        SortDirection::Desc => SortState {
            column: Some(column),
            direction: SortDirection::Asc,
        },
        SortDirection::Asc => SortState::default(),
    }
}

fn matches_query_lowercase(record: &ConnectionSnapshot, query_lower: &str) -> bool {
    query_lower.is_empty()
        || connection_host(record)
            .to_ascii_lowercase()
            .contains(query_lower)
        || record.rule_type.to_ascii_lowercase().contains(query_lower)
        || record
            .rule_payload
            .to_ascii_lowercase()
            .contains(query_lower)
}

#[cfg(test)]
#[path = "connections_test.rs"]
mod tests;
