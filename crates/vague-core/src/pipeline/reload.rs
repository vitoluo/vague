use std::net::IpAddr;
use std::sync::Arc;

use super::CorePipeline;
use crate::routing::{
    FlowProtocol, InboundKind, IpFamily, ReloadTarget, RouteRequest, RoutingEngine, RoutingMode,
};
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

impl CorePipeline {
    /// 从磁盘异步热重载代理探测配置。
    pub async fn reload_probe_config(&self) -> anyhow::Result<()> {
        let probe = Arc::clone(&self.inner.probe);
        let routing = self.inner.routing.clone();
        let path = routing.paths().probe_config_yaml.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            probe.reload_from_path_with_skip(&path, |entries| routing.compile_skip_matcher(entries))
        })
        .await
        .map_err(|error| anyhow::anyhow!("执行探测配置重载任务失败：{error}"))??;
        let cfg = self.inner.probe.config();
        self.inner.temp_probe.on_probe_config_reloaded(outcome, &cfg);
        Ok(())
    }

    /// 异步执行路由重载；仅在重载实际发布新快照且处于 `Rule` 模式时重匹配活跃连接并断开出站变更的连接。
    pub async fn reload_routing(&self, target: ReloadTarget) -> anyhow::Result<bool> {
        let is_full_reload = matches!(target, ReloadTarget::All);
        let routing = self.inner.routing.clone();
        let changed = tokio::task::spawn_blocking(move || routing.reload(target))
            .await
            .map_err(|error| anyhow::anyhow!("执行路由重载任务失败：{error}"))??;
        if !changed {
            return Ok(false);
        }
        if is_full_reload {
            self.inner.temp_probe.on_full_rules_reloaded();
        }
        if self.inner.routing.mode() != RoutingMode::Rule {
            return Ok(true);
        }

        let metas = self.inner.tracker.active_connection_metas();
        if !metas.is_empty() {
            self.close_changed_connections(metas).await;
        }
        Ok(true)
    }

    async fn close_changed_connections(&self, metas: Vec<(u64, ConnectionMeta)>) {
        const RELOAD_REMATCH_CONCURRENCY: usize = 32;

        let mut tasks = tokio::task::JoinSet::new();
        let mut pending = metas.into_iter();
        let mut closed = 0_usize;

        for _ in 0..RELOAD_REMATCH_CONCURRENCY {
            let Some((id, meta)) = pending.next() else {
                break;
            };
            spawn_rematch_task(&mut tasks, &self.inner.routing, &self.inner.tracker, id, meta);
        }
        while let Some(joined) = tasks.join_next().await {
            if matches!(joined, Ok(true)) {
                closed += 1;
            }
            if let Some((id, meta)) = pending.next() {
                spawn_rematch_task(&mut tasks, &self.inner.routing, &self.inner.tracker, id, meta);
            }
        }
        if closed > 0 {
            crate::log::debug(format_args!(
                "规则重载后检测到出站变更，已断开 {closed} 条活跃连接"
            ));
        }
    }
}

fn spawn_rematch_task(
    tasks: &mut tokio::task::JoinSet<bool>,
    routing: &RoutingEngine,
    tracker: &Arc<ConnectionTracker>,
    id: u64,
    meta: ConnectionMeta,
) {
    let routing = routing.clone();
    let tracker = Arc::clone(tracker);
    tasks.spawn(async move {
        let request = route_request_from_meta(&meta);
        let decision = routing.route(&request).await;
        if decision.outbound != meta.outbound {
            tracker.close_connection(id)
        } else {
            false
        }
    });
}

fn route_request_from_meta(meta: &ConnectionMeta) -> RouteRequest<'static> {
    let inbound = match meta.inbound_type {
        InboundType::Http => InboundKind::Http,
        InboundType::Tun => InboundKind::Tun,
        InboundType::Internal => InboundKind::Internal,
    };
    let protocol = match meta.network {
        NetworkType::Tcp => FlowProtocol::Tcp,
        NetworkType::Udp => FlowProtocol::Udp,
    };
    let trimmed = meta.host.trim();
    let ip_candidate = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(trimmed);
    let host_ip = ip_candidate.parse::<IpAddr>().ok();
    let (domain, dst_ip, ip_family_hint) = if !trimmed.is_empty() && host_ip.is_none() {
        (
            Some(trimmed.to_owned()),
            None,
            meta.destination_ip.map(ip_family_of),
        )
    } else {
        (None, meta.destination_ip.or(host_ip), None)
    };
    RouteRequest {
        inbound,
        protocol,
        domain,
        dst_ip,
        dst_port: meta.destination_port,
        ip_family_hint,
        process_name: meta.process_name.clone(),
        process_path: meta.process_path.clone(),
        // 规则重载重匹配仅评估常规规则，不携带 UDP 负载，符合不扫描强断存量 UDP 会话策略。
        udp_payload: None,
    }
}

fn ip_family_of(ip: IpAddr) -> IpFamily {
    match ip {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

#[cfg(test)]
#[path = "reload_test.rs"]
mod tests;
