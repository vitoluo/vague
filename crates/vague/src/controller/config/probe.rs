// 配置页核心联动后的探测目标可用性校验与自动关闭联动。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use slint::Weak;

use crate::MainWindow;
use crate::app::{config, probe_config};
use crate::clash::api::{self, ProxyEntry};
use crate::controller::common::{business, ui};
use crate::controller::settings::{self, SharedSettingsState};

pub(super) type ProxyMapFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(HashMap<String, ProxyEntry>, Option<String>), String>>
            + Send
            + 'a,
    >,
>;
pub(super) type ReloadFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// 当已启用配置发生核心级变更后，校验探测代理是否仍可用；若丢失则自动关闭探测并联动设置页。
pub(super) async fn check_probe_target(
    weak: &Weak<MainWindow>,
    settings_state: &SharedSettingsState,
) -> bool {
    check_probe_target_with(
        weak,
        settings_state,
        || Box::pin(async { api::get_proxies().await.map_err(|error| error.to_string()) }),
        || Box::pin(business::reload_probe_config()),
    )
    .await
}

async fn disable_probe_if_unchanged(checked_target: Option<String>) -> bool {
    let disabled = crate::runtime::spawn_blocking(move || {
        let mut changed = false;
        probe_config::try_update(|cfg| {
            if cfg.enabled && cfg.probe_proxy == checked_target {
                cfg.enabled = false;
                cfg.probe_proxy = None;
                changed = true;
            }
        })
        .map(|()| changed)
    })
    .await
    .map_err(|error| format!("自动关闭探测任务失败：{error}"))
    .and_then(|result| result);

    match disabled {
        Ok(changed) => changed,
        Err(error) => {
            crate::log::error(format_args!("自动关闭探测失败：{error}"));
            false
        }
    }
}

pub(super) async fn check_probe_target_with<Fetch, Reload>(
    weak: &Weak<MainWindow>,
    settings_state: &SharedSettingsState,
    fetch_proxies: Fetch,
    reload_probe: Reload,
) -> bool
where
    Fetch: FnOnce() -> ProxyMapFuture<'static>,
    Reload: FnOnce() -> ReloadFuture<'static>,
{
    let current = probe_config::get();
    if !current.enabled {
        return false;
    }
    let checked_target = current.probe_proxy;
    let has_enabled_config = config::configs().iter().any(|entry| entry.enabled);
    let lost = if checked_target.is_none() || !has_enabled_config {
        true
    } else {
        match fetch_proxies().await {
            Ok((proxies, probe_group_name)) => {
                !settings::build_probe_targets(&proxies, probe_group_name.as_deref())
                    .iter()
                    .any(|target| Some(target.name.as_str()) == checked_target.as_deref())
            }
            Err(error) => {
                crate::log::error(format_args!("校验探测代理出站失败：{error}"));
                return false;
            }
        }
    };
    if !lost || !disable_probe_if_unchanged(checked_target.clone()).await {
        return false;
    }
    if let Err(error) = reload_probe().await {
        crate::log::error(format_args!("自动关闭探测后重载核心失败：{error}"));
    }
    let settings_state = Arc::clone(settings_state);
    ui::invoke_ui(
        weak,
        "同步探测关闭状态 UI 回调失败",
        move |window| {
            settings::sync_probe_disabled(&window, &settings_state, checked_target.as_deref());
        },
    );
    true
}
