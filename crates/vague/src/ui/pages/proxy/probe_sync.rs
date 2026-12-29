// 代理页探测组元信息加载与探测代理回写同步。

use std::path::{Path, PathBuf};

use crate::config::probe as probe_config;
use crate::consts::PROBE_YAML_PATH;
use crate::event::CoreState;
use crate::service as business;
use crate::ui::bridge;

use super::state::SharedProxyState;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ProbeViewMeta {
    pub(super) show_probe_group: bool,
    pub(super) probe_proxy: Option<String>,
}

pub(super) fn read_probe_view_meta(root: &Path) -> ProbeViewMeta {
    ProbeViewMeta {
        show_probe_group: vague_rule::probe::has_valid_probe_rules_with_warnings(
            &root.join(PROBE_YAML_PATH),
            &mut crate::log::warning,
        ),
        probe_proxy: probe_config::try_get().and_then(|cfg| cfg.probe_proxy),
    }
}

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

pub(super) fn is_list_token_current(
    state: &SharedProxyState,
    token: u64,
    core_state: CoreState,
) -> bool {
    if !core_state.is_current() {
        return false;
    }
    let view = bridge::lock_unpoisoned(state);
    view.list_token == token && view.core_state == core_state
}

pub(super) async fn sync_selected_probe_proxy(node_name: String) -> bool {
    if let Err(error) = crate::ui::bridge::persist_blocking("探测代理", move || {
        probe_config::try_update(|cfg| cfg.probe_proxy = Some(node_name))
    })
    .await
    {
        crate::log::error(format_args!("回写 probe-config.yaml：{error}"));
        crate::ui::bridge::emit_toast(error, crate::ui::bridge::ToastKind::Error);
        return false;
    }
    if let Err(error) = business::reload_probe_config().await {
        crate::log::error(format_args!("代理页切换后热重载探测配置失败：{error}"));
    }
    true
}
