// 设置页 UWP 回环豁免状态辅助：使用 uwp_token 严格配对，杜绝交错操作导致忙碌态卡死。
#![cfg_attr(
    all(not(test), not(target_os = "windows")),
    allow(dead_code, reason = "UWP 回环豁免仅在 Windows 平台启用")
)]

use super::{SharedSettingsState, lock_state};

pub(super) fn enabled_uwp_packages(apps: &[crate::desktop::UwpApp]) -> Vec<String> {
    apps.iter()
        .filter(|app| app.enabled)
        .map(|app| app.package_family_name.clone())
        .collect()
}

pub(super) fn uwp_changes(current: &[String], desired: &[String]) -> Vec<(String, bool)> {
    let mut changes = current
        .iter()
        .filter(|value| !desired.contains(value))
        .cloned()
        .map(|value| (value, false))
        .collect::<Vec<_>>();
    changes.extend(
        desired
            .iter()
            .filter(|value| !current.contains(value))
            .cloned()
            .map(|value| (value, true)),
    );
    changes
}

pub(super) type UwpSavePlan = (Vec<String>, Vec<(String, bool)>, u64);

pub(super) enum UwpSaveBegin {
    Busy,
    NoChanges,
    Started(UwpSavePlan),
}

pub(super) fn begin_uwp_save(state: &SharedSettingsState) -> UwpSaveBegin {
    let mut view = lock_state(state);
    if view.operation_busy || view.applying_settings {
        return UwpSaveBegin::Busy;
    }
    let current = enabled_uwp_packages(&view.uwp_apps);
    let changes = uwp_changes(&current, &view.uwp_draft);
    if changes.is_empty() {
        return UwpSaveBegin::NoChanges;
    }
    view.operation_busy = true;
    let token = view.uwp_token.wrapping_add(1).max(1);
    view.uwp_token = token;
    UwpSaveBegin::Started((current, changes, token))
}

/// 结束 UWP 保存操作：仅校验 `view.uwp_token != token`。
pub(super) fn finish_uwp_save_state(
    state: &SharedSettingsState,
    token: u64,
    current: Vec<String>,
    result: Result<(), String>,
) -> Option<Result<(), String>> {
    let mut view = lock_state(state);
    if view.uwp_token != token {
        return None;
    }
    view.operation_busy = false;
    if result.is_err() {
        view.uwp_draft = current;
    }
    Some(result)
}
