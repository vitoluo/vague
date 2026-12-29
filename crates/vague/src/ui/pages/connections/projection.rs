// 连接页数据投影：可见连接筛选排序、主机/副信息文本与详情字段映射。

use std::borrow::Cow;
use std::cmp::Ordering;
use std::sync::Arc;

use vague_ipc::{ConnectionSnapshot, InboundType, NetworkType};

use super::state::{ConnectionTab, ConnectionsViewState, SortColumn, SortDirection, SortState};
use crate::ui::bridge::{format_bytes, format_rate};

#[derive(Debug, Clone)]
pub(crate) struct VisibleConnection {
    pub(crate) identity: String,
    pub(crate) record: Arc<ConnectionSnapshot>,
}

pub(crate) fn visible_connections(state: &ConnectionsViewState) -> Vec<VisibleConnection> {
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
                record: Arc::clone(&closed.record),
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
        Some(SortColumn::Host) => connection_host(&left.record).cmp(&connection_host(&right.record)),
        Some(SortColumn::DownloadRate) => left.record.download_rate.cmp(&right.record.download_rate),
        Some(SortColumn::UploadRate) => left.record.upload_rate.cmp(&right.record.upload_rate),
        Some(SortColumn::Download) => left.record.download_bytes.cmp(&right.record.download_bytes),
        Some(SortColumn::Upload) => left.record.upload_bytes.cmp(&right.record.upload_bytes),
    };
    let directed = match sort.column {
        Some(_) if sort.direction == SortDirection::Asc => value_order,
        Some(_) => value_order.reverse(),
        None => value_order,
    };
    if directed == Ordering::Equal {
        left.identity.cmp(&right.identity)
    } else {
        directed
    }
}

pub(crate) fn cycle_sort(current: SortState, column: SortColumn) -> SortState {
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

pub(crate) fn connection_host(record: &ConnectionSnapshot) -> Cow<'_, str> {
    if !record.host.is_empty() {
        Cow::Borrowed(&record.host)
    } else if let Some(ip) = record.destination_ip {
        Cow::Owned(ip.to_string())
    } else {
        Cow::Borrowed("未知主机")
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

pub(crate) fn record_for_identity<'a>(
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

pub(crate) fn secondary_text(record: &ConnectionSnapshot) -> String {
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
        let payload = if record.rule_payload.is_empty() {
            "-"
        } else {
            &record.rule_payload
        };
        push_secondary_part(&mut out, &format!("{}: {payload}", record.rule_type));
    }
    out
}

pub(crate) fn detail_fields(record: &ConnectionSnapshot) -> Vec<(&'static str, String)> {
    let mut fields = vec![
        ("连接 ID", record.id.to_string()),
        ("入站类型", inbound_label(record.inbound_type).to_string()),
        ("网络协议", network_label(record.network).to_string()),
        ("目标主机", record.host.clone()),
        (
            "目标 IP",
            record
                .destination_ip
                .map_or_else(String::new, |ip| ip.to_string()),
        ),
        ("目标端口", record.destination_port.to_string()),
        ("源 IP", record.source_ip.to_string()),
        ("源端口", record.source_port.to_string()),
        (
            "进程名称",
            record.process_name.clone().unwrap_or_default(),
        ),
    ];
    if let Some(path) = record.process_path.as_deref()
        && !path.is_empty()
    {
        fields.push(("进程路径", path.to_string()));
    }
    fields.push(("匹配规则", record.rule_type.clone()));
    fields.push(("规则内容", record.rule_payload.clone()));
    fields.push(("出站目标", record.outbound.clone()));
    fields.push(("已上传", format_bytes(record.upload_bytes)));
    fields.push(("已下载", format_bytes(record.download_bytes)));
    fields.push(("上传速度", format_rate(record.upload_rate as f64)));
    fields.push(("下载速度", format_rate(record.download_rate as f64)));
    fields.push(("建立时间", record.start_time.clone()));
    fields
}
