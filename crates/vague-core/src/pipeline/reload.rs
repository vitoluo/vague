use std::net::IpAddr;
use std::sync::Arc;

use super::CorePipeline;
use crate::routing::{
    FlowProtocol, InboundKind, ReloadTarget, RouteRequest, RoutingEngine, RoutingMode,
};
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

impl CorePipeline {
    /// 按新旧 `ProxyConfig` 差异原子应用管线运行态，并返回是否实际重建了 Fake-IP 池（附新版本号）。
    pub fn apply_proxy_config(
        &self,
        next: &vague_rule::proxy_config::ProxyConfig,
        prev: &vague_rule::proxy_config::ProxyConfig,
        next_pools: Option<vague_rule::FakeIpPools>,
        next_split: Option<crate::dns::split::DnsSplitState>,
    ) -> Option<u64> {
        if next.routing_mode != prev.routing_mode {
            self.set_mode(next.routing_mode);
            self.inner.tracker.close_all_connections();
        }
        if next.proxy.block_quic_proxy != prev.proxy.block_quic_proxy {
            self.set_block_quic_proxy(next.proxy.block_quic_proxy);
        }
        if next.dns.outbound_priority != prev.dns.outbound_priority {
            self.inner
                .ip_runtime
                .set_outbound_priority(next.dns.outbound_priority);
        }
        // 先切换池并清 Fake-IP 双映射，再替换 DNS 分流状态并清 DnsCache。
        let updated_pool_rev = next_pools.and_then(|pools| {
            self.inner
                .fake_ips
                .reconfigure(pools)
                .then(|| self.inner.fake_ips.pool_revision())
        });
        if let Some(split) = next_split {
            self.inner.dns.replace_split_state(split);
            self.inner.dns_config.store(Arc::new(next.dns.clone()));
        }
        updated_pool_rev
    }

    /// 在 `reload_lock -> geodata` 锁序内编译并原子提交 `DnsConfig` 与 `DnsSplitState`。
    pub fn apply_dns_config_locked(
        &self,
        dns_cfg: &vague_rule::proxy_config::DnsConfig,
    ) -> anyhow::Result<()> {
        self.inner.routing.apply_dns_config_locked(dns_cfg, |split| {
            self.inner.dns.replace_split_state(split);
            self.inner.dns_config.store(Arc::new(dns_cfg.clone()));
        })
    }

    /// 从磁盘异步热重载代理配置全量运行态字段（供独立管线测试与无 daemon 场景使用）。
    pub async fn reload_proxy_config(&self) -> anyhow::Result<()> {
        let paths = self.inner.routing.paths().clone();
        let (next_cfg, pools) = tokio::task::spawn_blocking(move || {
            let config = vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml)?;
            let pools = vague_rule::FakeIpPools::try_from_tun_config(&config.tun)?;
            Ok::<_, anyhow::Error>((config, pools))
        })
        .await
        .map_err(|error| anyhow::anyhow!("执行代理配置重载任务失败：{error}"))??;
        let prev_dns = self.inner.dns_config.load_full();
        let dns_changed = *prev_dns != next_cfg.dns;
        let prev_cfg = vague_rule::proxy_config::ProxyConfig {
            routing_mode: self.inner.routing.mode(),
            proxy: vague_rule::proxy_config::ProxySettings {
                block_quic_proxy: self.inner.routing.block_quic_proxy(),
                ..Default::default()
            },
            dns: (*prev_dns).clone(),
            ..Default::default()
        };
        let pool_changed = self.inner.fake_ips.pools() != pools;
        self.apply_proxy_config(&next_cfg, &prev_cfg, pool_changed.then_some(pools), None);
        if dns_changed {
            let pipeline = self.clone();
            let dns_cfg = next_cfg.dns;
            tokio::task::spawn_blocking(move || pipeline.apply_dns_config_locked(&dns_cfg))
                .await
                .map_err(|error| anyhow::anyhow!("执行 DNS 分流重载任务失败：{error}"))??;
        }
        Ok(())
    }

    /// 从磁盘异步热重载代理探测配置。
    pub async fn reload_probe_config(&self) -> anyhow::Result<()> {
        let probe = Arc::clone(&self.inner.probe);
        let routing = self.inner.routing.clone();
        let path = routing.paths().probe_config_yaml.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let cfg = crate::probe::load_probe_config(&path)?;
            Ok::<_, anyhow::Error>(routing.reload_probe_skip_locked(cfg, |cfg, matcher| {
                probe.apply_loaded_config(cfg, matcher)
            }))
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
        let is_geodata_reload = matches!(target, ReloadTarget::GeoData { .. });
        let routing = self.inner.routing.clone();
        let probe = Arc::clone(&self.inner.probe);
        let dns = Arc::clone(&self.inner.dns);
        let inner = Arc::clone(&self.inner);
        let changed = tokio::task::spawn_blocking(move || {
            if is_full_reload || is_geodata_reload {
                routing.reload_with_consumers(
                    target,
                    || probe.config().skip_list.clone(),
                    // 须在持有 reload_lock 后再读取最新 dns_config，防止并发 apply_dns_config_locked 丢更新。
                    || (*inner.dns_config.load_full()).clone(),
                    |skip_matcher, dns_split| {
                        if let Some(matcher) = skip_matcher {
                            probe.replace_skip_matcher(matcher);
                        }
                        if let Some(split) = dns_split {
                            dns.replace_split_state(split);
                        }
                    },
                )
            } else {
                routing.reload(target)
            }
        })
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
    // 域名连接不按已解析目标 IP 限定地址族，避免重载重匹配屏蔽异族 IP-CIDR 规则。
    let (domain, dst_ip, ip_family_hint) = if !trimmed.is_empty() && host_ip.is_none() {
        (Some(trimmed.to_owned()), None, None)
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

#[cfg(test)]
#[path = "reload_test.rs"]
mod tests;
