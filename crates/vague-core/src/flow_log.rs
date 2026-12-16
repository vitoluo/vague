use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    outbound::{DirectConnectError, OutboundError, OutboundTarget},
    probe::{ProbeFailureReason, ProbeTarget},
    routing::{RouteAction, RouteDecision},
};

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(0);

tokio::task_local! {
    static CURRENT_FLOW_ID: u64;
}

/// 生成进程内全局单调递增的流量标识。
pub(crate) fn next_flow_id() -> u64 {
    NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed) + 1
}

/// 在异步作用域内绑定当前任务的 `flow_id`。
pub(crate) async fn scope_flow_id<F: Future>(id: u64, fut: F) -> F::Output {
    CURRENT_FLOW_ID.scope(id, fut).await
}

/// 读取当前异步任务绑定的 `flow_id`。
pub(crate) fn current_flow_id() -> Option<u64> {
    CURRENT_FLOW_ID.try_with(|id| *id).ok()
}

/// 将可选 `flow_id` 或任务上下文 `flow_id` 格式化为日志字段值。
pub(crate) fn flow_id_label(flow_id: Option<u64>) -> String {
    flow_id
        .or_else(current_flow_id)
        .map_or_else(|| "无".to_owned(), |id| id.to_string())
}

/// 格式化出站目标为 `host:port` 或 `ip:port`。
pub(crate) fn format_outbound_target(target: &OutboundTarget) -> String {
    match target {
        OutboundTarget::Domain { host, port } => format!("{host}:{port}"),
        OutboundTarget::Ip(addr) => addr.to_string(),
    }
}

/// 判断 I/O 错误是否属于超时错误。
pub(crate) fn is_timeout_io_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::TimedOut
}

/// 判断 I/O 错误是否属于正常关闭或停机取消，无需告警。
pub(crate) fn is_normal_or_cancelled_io_error(error: &io::Error, cancelled: bool) -> bool {
    let _ = cancelled;
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// 检查 `anyhow::Error` 错误链是否包含超时原因。
pub(crate) fn is_anyhow_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<tokio::time::error::Elapsed>()
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(is_timeout_io_error)
    })
}

fn route_action_tag(action: &RouteAction) -> &'static str {
    match action {
        RouteAction::Direct => "DIRECT",
        RouteAction::Proxy(_) => "PROXY",
        RouteAction::Reject => "REJECT",
        RouteAction::RejectDrop => "REJECT-DROP",
    }
}

/// 记录全链路统一路由命中日志（涵盖 DIRECT / PROXY / REJECT / REJECT-DROP）。
pub(crate) fn log_route_hit(
    flow_id: u64,
    inbound: &str,
    protocol: &str,
    source: SocketAddr,
    target: &str,
    decision: &RouteDecision,
) {
    crate::log::info(format_args!(
        "路由命中 flow_id={flow_id} inbound={inbound} protocol={protocol} source={source} target={target} action={} outbound={} match_source={:?} rule={},{}",
        route_action_tag(&decision.action),
        decision.outbound,
        decision.source,
        decision.rule_type,
        decision.rule_payload,
    ));
}

/// 记录 TUN Fake-IP 还原调试日志。
pub(crate) fn log_fake_ip_restore(
    flow_id: u64,
    transport: &str,
    fake_ip: IpAddr,
    domain: &str,
    port: u16,
) {
    crate::log::debug(format_args!(
        "Fake-IP还原 flow_id={flow_id} transport={transport} fake_ip={fake_ip} target={domain}:{port}",
    ));
}

/// 记录跳过代理探测调试日志。
pub(crate) fn log_probe_skip(
    flow_id: Option<u64>,
    inbound: &str,
    protocol: &str,
    target: &ProbeTarget,
) {
    crate::log::debug(format_args!(
        "跳过代理探测 flow_id={} inbound={inbound} protocol={protocol} target={target}",
        flow_id_label(flow_id),
    ));
}

/// 记录代理探测验证通过调试日志。
pub(crate) fn log_probe_verify_passed(flow_id: Option<u64>, target: &ProbeTarget) {
    crate::log::debug(format_args!(
        "代理探测验证通过 flow_id={} target={target}",
        flow_id_label(flow_id),
    ));
}

/// 记录单次代理探测验证失败回滚调试日志。
pub(crate) fn log_probe_verify_rollback(
    flow_id: Option<u64>,
    target: &ProbeTarget,
    reason: ProbeFailureReason,
) {
    crate::log::debug(format_args!(
        "代理探测验证失败回滚 flow_id={} target={target} reason={reason}",
        flow_id_label(flow_id),
    ));
}

/// 记录代理探测连续不达标自动跳过调试日志。
pub(crate) fn log_probe_auto_skip(
    flow_id: Option<u64>,
    target: &ProbeTarget,
    reason: ProbeFailureReason,
) {
    crate::log::debug(format_args!(
        "代理探测连续不达标已自动跳过 flow_id={} target={target} reason={reason}",
        flow_id_label(flow_id),
    ));
}

/// 按错误类别记录出站连接失败（超时归为 `warn`，非超时非取消归为 `error`）。
pub(crate) fn log_outbound_error(
    flow_id: Option<u64>,
    context: &str,
    target: &str,
    error: &OutboundError,
    cancelled: bool,
) {
    let fid = flow_id_label(flow_id);
    match error {
        OutboundError::Rejected | OutboundError::Dropped => {}
        OutboundError::UnknownProxyTarget(name) => crate::log::error(format_args!(
            "{context}失败 flow_id={fid} target={target}：缺少代理目标凭据 {name}"
        )),
        OutboundError::DirectConnect(DirectConnectError::Cancelled(_)) => {}
        OutboundError::DirectConnect(DirectConnectError::ConnectTimeout(err)) => {
            crate::log::warning(format_args!(
                "{context}超时 flow_id={fid} target={target}：{err}"
            ));
        }
        OutboundError::DirectConnect(err) => {
            if !cancelled {
                crate::log::error(format_args!(
                    "{context}失败 flow_id={fid} target={target}：{err}"
                ));
            }
        }
        OutboundError::Io(err) => log_io_error(Some(flow_id.or_else(current_flow_id).unwrap_or(0)).filter(|&v| v > 0), context, target, err, cancelled),
    }
}

/// 按错误类别记录 I/O 失败（超时归为 `warn`，正常关闭与停机取消忽略，其余归为 `error`）。
pub(crate) fn log_io_error(
    flow_id: Option<u64>,
    context: &str,
    target: &str,
    error: &io::Error,
    cancelled: bool,
) {
    if is_normal_or_cancelled_io_error(error, cancelled) {
        return;
    }
    let fid = flow_id_label(flow_id);
    if is_timeout_io_error(error) {
        crate::log::warning(format_args!(
            "{context}超时 flow_id={fid} target={target}：{error}"
        ));
    } else if !cancelled {
        crate::log::error(format_args!(
            "{context}失败 flow_id={fid} target={target}：{error}"
        ));
    }
}
