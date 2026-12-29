// 设置页运行时副作用接口：便于单元测试隔离系统代理、开机自启与核心重载。

use std::future::Future;
use std::pin::Pin;

use vague_ipc::IpcError;

use crate::clash::{api, core};
use crate::config::proxy_config;
use crate::service as business;

pub(super) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(super) trait SettingsEffects: Send + Sync {
    fn set_auto_start(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>>;
    fn select_probe_proxy(&self, target: String) -> BoxFuture<'_, Result<(), String>>;
    fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>>;
    fn reload_proxy_config(&self) -> BoxFuture<'_, Result<(), IpcError>>;
    fn reload_clash_config(&self) -> BoxFuture<'_, Result<(), String>>;
    fn set_proxy_bypass(&self, values: Vec<String>) -> BoxFuture<'_, Result<(), String>>;
    fn refresh_system_proxy(
        &self,
        proxy: proxy_config::ProxySettings,
    ) -> BoxFuture<'_, Result<(), String>>;
    fn refresh_geodata(&self, cfg: vague_rule::proxy_config::GeoDataConfig);
}

pub(super) struct LiveSettingsEffects;

impl SettingsEffects for LiveSettingsEffects {
    fn set_auto_start(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                crate::desktop::set_auto_start(enabled).map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("设置开机自启任务失败：{error}"))?
        })
    }

    fn select_probe_proxy(&self, target: String) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let Some(group_name) = core::current_probe_group_name() else {
                return Ok(());
            };
            api::select_proxy(&group_name, &target)
                .await
                .map_err(|error| error.to_string())
        })
    }

    fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::reload_probe_config())
    }

    fn reload_proxy_config(&self) -> BoxFuture<'_, Result<(), IpcError>> {
        Box::pin(business::reload_proxy_config())
    }

    fn reload_clash_config(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::reload_clash_config())
    }

    fn set_proxy_bypass(&self, values: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                vague_platform::set_proxy_bypass(&values).map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("刷新平台跳过代理任务失败：{error}"))?
        })
    }

    fn refresh_system_proxy(
        &self,
        proxy: proxy_config::ProxySettings,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::refresh_system_proxy_if_active(proxy))
    }

    fn refresh_geodata(&self, cfg: vague_rule::proxy_config::GeoDataConfig) {
        business::notify_geodata_config_changed(cfg);
    }
}
