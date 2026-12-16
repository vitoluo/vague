// 设置页外部副作用抽象及实时实现。

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use crate::app::config;
use crate::clash::core;
use crate::controller::common::business::{self, TunSettingsApplyResult};
use crate::platform;

pub(super) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 外部运行时副作用抽象，便于单元测试精准验证仅变更段触发对应动作。
pub(super) trait SettingsEffects: Send + Sync {
    fn set_auto_start(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>>;
    fn set_block_quic_proxy(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>>;
    fn set_proxy_bypass(&self, values: Vec<String>) -> BoxFuture<'_, Result<(), String>>;
    fn apply_proxy_settings(
        &self,
        proxy: config::ProxySettings,
    ) -> BoxFuture<'_, Result<(), String>>;
    fn apply_tun_settings(
        &self,
        root: PathBuf,
        tun: config::TunConfig,
    ) -> BoxFuture<'_, Result<TunSettingsApplyResult, String>>;
    fn on_clash_config_changed(&self, root: PathBuf) -> BoxFuture<'_, Result<(), String>>;
    fn select_probe_proxy(&self, target: String) -> BoxFuture<'_, Result<(), String>>;
    fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>>;
}

pub(super) struct LiveSettingsEffects;

impl SettingsEffects for LiveSettingsEffects {
    fn set_auto_start(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                crate::desktop::set_auto_start(enabled).map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("开机自启任务失败：{error}"))
            .and_then(|result| result)
        })
    }

    fn set_block_quic_proxy(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::set_block_quic_proxy(enabled))
    }

    fn set_proxy_bypass(&self, values: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                platform::set_proxy_bypass(&values).map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("平台跳过代理刷新任务失败：{error}"))
            .and_then(|result| result)
        })
    }

    fn apply_proxy_settings(
        &self,
        proxy: config::ProxySettings,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::apply_proxy_settings(proxy))
    }

    fn apply_tun_settings(
        &self,
        root: PathBuf,
        tun: config::TunConfig,
    ) -> BoxFuture<'_, Result<TunSettingsApplyResult, String>> {
        Box::pin(business::apply_tun_settings(root, tun))
    }

    fn on_clash_config_changed(&self, root: PathBuf) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                core::on_config_changed(&root).map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("核心重载任务失败：{error}"))
            .and_then(|result| result)
        })
    }

    fn select_probe_proxy(&self, target: String) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let Some(group) = core::current_probe_group_name() else {
                return Ok(());
            };
            crate::clash::api::select_proxy(&group, &target)
                .await
                .map_err(|error| error.to_string())
        })
    }

    fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(business::reload_probe_config())
    }
}
