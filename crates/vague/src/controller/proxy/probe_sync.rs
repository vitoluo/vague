use std::path::{Path, PathBuf};

use crate::app::probe_config;
use crate::consts::PROBE_YAML_PATH;
use crate::controller::common::business;
use crate::event::CoreState;

use super::state::SharedProxyState;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ProbeViewMeta {
    pub(super) show_probe_group: bool,
    pub(super) probe_proxy: Option<String>,
}

/// 同步读取 `data/probe.yaml` 是否存在可用规则与当前 `probe_proxy` 配置。
pub(super) fn read_probe_view_meta(root: &Path) -> ProbeViewMeta {
    ProbeViewMeta {
        show_probe_group: vague_core::probe::has_valid_probe_rules(&root.join(PROBE_YAML_PATH)),
        probe_proxy: probe_config::try_get().and_then(|cfg| cfg.probe_proxy),
    }
}

/// 在阻塞线程池读取探测规则可见性与当前 `probe_proxy`，避免阻塞 UI 主线程。
pub(super) async fn load_probe_view_meta(root: PathBuf) -> ProbeViewMeta {
    crate::runtime::spawn_blocking(move || read_probe_view_meta(&root))
        .await
        .unwrap_or_else(|error| {
            crate::log::error(format_args!("读取探测规则可见性失败：{error}"));
            ProbeViewMeta {
                show_probe_group: false,
                probe_proxy: probe_config::try_get().and_then(|cfg| cfg.probe_proxy),
            }
        })
}

/// 校验证明代理页切换请求仍为当前最新令牌且核心修订未切换。
pub(super) fn is_selection_token_current(
    state: &SharedProxyState,
    token: u64,
    core_state: CoreState,
) -> bool {
    if !core_state.is_current() {
        return false;
    }
    let view = crate::controller::common::ui::lock_unpoisoned(state);
    view.selection_token == token && view.core_state == core_state
}

/// 仅更新 `data/probe-config.yaml` 中的 `probe_proxy` 并触发核心配置热重载。
pub(super) async fn sync_selected_probe_proxy(node_name: String) -> bool {
    let persisted = crate::runtime::spawn_blocking(move || {
        probe_config::try_update(|cfg| cfg.probe_proxy = Some(node_name))
    })
    .await
    .map_err(|error| format!("回写探测代理任务失败：{error}"))
    .and_then(|result| result);

    if let Err(error) = persisted {
        crate::log::error(format_args!("回写探测代理至 probe-config.yaml 失败：{error}"));
        return false;
    }
    if let Err(error) = business::reload_probe_config().await {
        crate::log::error(format_args!("代理页切换后热重载探测配置失败：{error}"));
    }
    true
}
