// 设置页探测目标缓存与跨页 ProbeSyncSink 处理器。

use std::sync::Arc;

use crate::config::{probe as probe_config, proxy_config};
use crate::ui::pages::probe_sync::{ProbeSyncEvent, ProbeSyncHandler};

use super::{SettingsViewState, SharedSettingsState, lock_state};

pub(super) fn clear_probe_targets(view: &mut SettingsViewState) {
    view.probe_targets.clear();
    view.probe_targets_revision = None;
    view.probe_targets_loading_revision = None;
    view.probe_targets_token = view.probe_targets_token.wrapping_add(1).max(1);
}

pub(crate) fn sync_event_handler(state: SharedSettingsState) -> ProbeSyncHandler {
    Arc::new(move |event| {
        let committed = proxy_config::get();
        let Some(committed_probe) = probe_config::try_get() else {
            return;
        };
        let mut view = lock_state(&state);
        if view.applying_settings {
            return;
        }
        match event {
            ProbeSyncEvent::ProxySelected(target) => {
                view.probe_draft.probe_proxy = Some(target);
                view.recompute_dirty(&committed, &committed_probe);
            }
            ProbeSyncEvent::ProbeDisabled { removed_target } => {
                clear_probe_targets(&mut view);
                if view.probe_draft.probe_proxy == removed_target {
                    view.probe_draft.enabled = false;
                    view.probe_draft.probe_proxy = None;
                }
                view.recompute_dirty(&committed, &committed_probe);
            }
        }
    })
}
