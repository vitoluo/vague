use std::path::PathBuf;
use std::sync::Mutex;

use super::apply::{FailedSegments, SettingsDiff, execute_apply_plan};
use super::dialog::{apply_list_to_draft, enabled_uwp_packages, release_dialog_state, uwp_changes};
use super::effects::{BoxFuture, SettingsEffects};
use super::probe::{ProbeTarget, clear_probe_targets, sync_probe_disabled};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use super::validation::validate_tun_device;
use super::validation::{
    default_list, is_valid_bind_address, is_valid_bypass_entry, is_valid_ip_cidr, list_summary,
    log_level_from_index, log_level_index, normalize_list_items, parse_proxy_port,
    tun_device_or_default, validate_list, validate_tun_settings,
};
use super::*;
use crate::app::config::{self, LogLevel, ThemeMode, TunConfig};
use crate::app::probe_config;
use crate::controller::common::business::TunSettingsApplyResult;

mod apply_test;
mod dialog_test;
mod probe_test;
mod validation_test;

#[derive(Default)]
pub(super) struct RecordingEffects {
    pub(super) calls: Mutex<Vec<String>>,
    pub(super) fail_auto_start: bool,
    pub(super) fail_clash: bool,
    pub(super) fail_probe_select: bool,
    pub(super) fail_probe_reload: bool,
}

impl RecordingEffects {
    fn record(&self, tag: impl Into<String>) {
        self.calls.lock().unwrap().push(tag.into());
    }

    pub(super) fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SettingsEffects for RecordingEffects {
    fn set_auto_start(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        self.record(format!("auto_start:{enabled}"));
        let fail = self.fail_auto_start;
        Box::pin(async move {
            if fail { Err("权限不足".to_string()) } else { Ok(()) }
        })
    }

    fn set_block_quic_proxy(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        self.record(format!("block_quic_proxy:{enabled}"));
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                config::try_update(|cfg| cfg.settings.proxy.block_quic_proxy = enabled)
            })
            .await
            .unwrap()
        })
    }

    fn set_proxy_bypass(&self, values: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
        self.record(format!("bypass:{}", values.len()));
        Box::pin(async { Ok(()) })
    }

    fn apply_proxy_settings(
        &self,
        proxy: config::ProxySettings,
    ) -> BoxFuture<'_, Result<(), String>> {
        self.record(format!("proxy_ingress:{}", proxy.port));
        Box::pin(async move {
            crate::runtime::spawn_blocking(move || {
                config::try_update(|cfg| {
                    cfg.settings.proxy.allow_lan = proxy.allow_lan;
                    cfg.settings.proxy.bind_address = proxy.bind_address;
                    cfg.settings.proxy.port = proxy.port;
                })
            })
            .await
            .unwrap()
        })
    }

    fn apply_tun_settings(
        &self,
        _root: PathBuf,
        tun: TunConfig,
    ) -> BoxFuture<'_, Result<TunSettingsApplyResult, String>> {
        self.record(format!("tun:{}", tun.mtu));
        Box::pin(async { Ok(TunSettingsApplyResult::SavedForNextTunStart) })
    }

    fn on_clash_config_changed(&self, _root: PathBuf) -> BoxFuture<'_, Result<(), String>> {
        self.record("clash_reload");
        let fail = self.fail_clash;
        Box::pin(async move {
            if fail { Err("核心重启失败".to_string()) } else { Ok(()) }
        })
    }

    fn select_probe_proxy(&self, target: String) -> BoxFuture<'_, Result<(), String>> {
        self.record(format!("probe_select:{target}"));
        let fail = self.fail_probe_select;
        Box::pin(async move {
            if fail { Err("策略组不存在".to_string()) } else { Ok(()) }
        })
    }

    fn reload_probe_config(&self) -> BoxFuture<'_, Result<(), String>> {
        self.record("probe_reload");
        let fail = self.fail_probe_reload;
        Box::pin(async move {
            if fail { Err("管道未打开".to_string()) } else { Ok(()) }
        })
    }
}

pub(super) fn tmp_settings_root(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("vague_settings_test_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    dir
}
