use std::sync::Arc;

use tokio::sync::oneshot;
use vague_core::pipeline::CorePipeline;
use vague_ipc::ErrorCode;
use vague_rule::FakeIpPools;
use vague_rule::proxy_config::{ProxyConfig, ProxySettings, load_proxy_config};

use super::types::{DataPlaneControl, ProxyReloadRequest, TunReloadRequest};

pub(super) type ReloadTaskError = (Option<ErrorCode>, String);

/// 协调 `data/proxy-config.yaml` 的加载、唯一校验、监听器与 TUN 候选试切/回滚及管线差量应用。
pub(super) async fn coordinate_proxy_config_reload(
    data_plane: DataPlaneControl,
    pipeline: CorePipeline,
) -> Result<(), ReloadTaskError> {
    let _op_guard = data_plane.control_op_lock.lock().await;
    let paths = pipeline.routing().paths().clone();
    let (next_cfg, next_pools) = tokio::task::spawn_blocking(move || {
        let config = load_proxy_config(&paths.proxy_config_yaml)?;
        let pools = FakeIpPools::try_from_tun_config(&config.tun)?;
        Ok::<_, anyhow::Error>((Arc::new(config), pools))
    })
    .await
    .map_err(|error| (None, format!("执行代理配置重载任务失败：{error}")))?
    .map_err(|error| (Some(ErrorCode::ReloadProxyConfigFailed), error.to_string()))?;

    let prev_cfg = data_plane.proxy_config();
    let proxy_ingress_changed = prev_cfg.proxy.allow_lan != next_cfg.proxy.allow_lan
        || prev_cfg.proxy.bind_address != next_cfg.proxy.bind_address
        || prev_cfg.proxy.port != next_cfg.proxy.port;
    let tun_changed = prev_cfg.tun != next_cfg.tun;
    let fake_ip_changed = prev_cfg.tun.fake_ipv4_pool != next_cfg.tun.fake_ipv4_pool
        || prev_cfg.tun.fake_ipv6_pool != next_cfg.tun.fake_ipv6_pool;
    let dns_changed = prev_cfg.dns != next_cfg.dns;

    let snapshot = data_plane.snapshot();
    let system_proxy_enabled = snapshot.as_ref().is_some_and(|s| s.system_proxy_enabled);
    let tun_enabled = snapshot.as_ref().is_some_and(|s| s.tun_enabled);

    let mut proxy_applied = false;
    if system_proxy_enabled && proxy_ingress_changed {
        send_proxy_reload(&data_plane, next_cfg.proxy.clone()).await?;
        proxy_applied = true;
    }

    let mut fake_ip_reconfigured_in_tun = false;
    if tun_enabled && tun_changed {
        let applied_rev = match send_tun_reload(
            &data_plane,
            Arc::clone(&next_cfg),
            next_pools,
            fake_ip_changed,
        )
        .await
        {
            Ok(rev) => rev,
            Err(err) => {
                if proxy_applied {
                    rollback_proxy_reload(&data_plane, prev_cfg.proxy.clone()).await;
                }
                return Err(err);
            }
        };
        fake_ip_reconfigured_in_tun = applied_rev.is_some();
    }

    let pools_for_pipeline = (fake_ip_changed && !fake_ip_reconfigured_in_tun).then_some(next_pools);
    // 保持先切 Fake-IP 池并清双映射、再替换 DnsSplitState 并清 DnsCache 的顺序不变式；
    // dns_cfg 已在 load_proxy_config 预校验，仅在提交成功后更新 data_plane.proxy_config。
    // 若此处遇 JoinError 或运行期异常，已下发的监听/TUN 重载不会自动回滚，仅返回错误上报。
    pipeline.apply_proxy_config(&next_cfg, &prev_cfg, pools_for_pipeline, None);
    if dns_changed {
        let dns_cfg = next_cfg.dns.clone();
        tokio::task::spawn_blocking(move || pipeline.apply_dns_config_locked(&dns_cfg))
            .await
            .map_err(|error| (None, format!("执行 DNS 分流重载任务失败：{error}")))?
            .map_err(|error| (Some(ErrorCode::ReloadProxyConfigFailed), error.to_string()))?;
    }
    data_plane.set_proxy_config(Arc::clone(&next_cfg));
    Ok(())
}

async fn send_proxy_reload(
    data_plane: &DataPlaneControl,
    proxy: ProxySettings,
) -> Result<(), ReloadTaskError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let request = ProxyReloadRequest {
        proxy,
        reply: reply_tx,
    };
    data_plane
        .proxy_reload_tx
        .send(request)
        .await
        .map_err(|_| {
            (
                Some(ErrorCode::ProxyListenerFailed),
                "系统代理重载通道已关闭".to_owned(),
            )
        })?;
    let reply = reply_rx.await.map_err(|_| {
        (
            Some(ErrorCode::ProxyListenerFailed),
            "系统代理重载回执通道已关闭".to_owned(),
        )
    })?;
    reply.map_err(|error| (Some(error.code), error.message))
}

async fn rollback_proxy_reload(data_plane: &DataPlaneControl, prev_proxy: ProxySettings) {
    if let Err((_, message)) = send_proxy_reload(data_plane, prev_proxy).await {
        vague_common::log::error(format_args!(
            "TUN 重载失败后回滚系统代理监听器失败：{message}"
        ));
    }
}

async fn send_tun_reload(
    data_plane: &DataPlaneControl,
    config: Arc<ProxyConfig>,
    pools: FakeIpPools,
    fake_ip_changed: bool,
) -> Result<Option<u64>, ReloadTaskError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let request = TunReloadRequest {
        config,
        pools,
        fake_ip_changed,
        reply: reply_tx,
    };
    data_plane
        .tun_reload_tx
        .send(request)
        .await
        .map_err(|_| {
            (
                Some(ErrorCode::InitializationFailed),
                "TUN 数据面重载通道已关闭".to_owned(),
            )
        })?;
    let reply = reply_rx.await.map_err(|_| {
        (
            Some(ErrorCode::InitializationFailed),
            "TUN 数据面重载回执通道已关闭".to_owned(),
        )
    })?;
    reply.map_err(|code| (Some(code), format!("TUN 数据面重载失败：{code}")))
}
