use slint::{ComponentHandle, Model, ModelRc, VecModel};

use crate::app::config::{self, ConfigEntry, SourceType};
use crate::controller::common::source::{self, SourceListState};
use crate::controller::common::ui;
use crate::{ConfigModel, ConfigRow, MainWindow};

pub(super) fn display_name(entry: &ConfigEntry) -> String {
    if !entry.name.trim().is_empty() {
        return entry.name.clone();
    }
    source::display_name_for_path(&entry.path)
}

pub(super) fn sorted_entries(entries: &[ConfigEntry]) -> Vec<ConfigEntry> {
    let mut entries = entries.to_vec();
    entries.sort_by_key(|entry| (!entry.enabled, entry.sort));
    entries
}

pub(super) fn next_sort(entries: &[ConfigEntry]) -> i64 {
    entries
        .iter()
        .map(|entry| entry.sort)
        .max()
        .unwrap_or(-1)
        .saturating_add(1)
}

fn assign_sequential_sort(mut entries: Vec<ConfigEntry>) -> Vec<ConfigEntry> {
    for (index, entry) in entries.iter_mut().enumerate() {
        entry.sort = index as i64;
    }
    entries
}

fn normalize_entries(entries: &[ConfigEntry]) -> Vec<ConfigEntry> {
    assign_sequential_sort(sorted_entries(entries))
}

fn enabled_paths(entries: &[ConfigEntry]) -> Vec<String> {
    sorted_entries(entries)
        .into_iter()
        .filter(|entry| entry.enabled)
        .map(|entry| entry.path)
        .collect()
}

pub(super) fn enabled_order_changed(before: &[ConfigEntry], after: &[ConfigEntry]) -> bool {
    enabled_paths(before) != enabled_paths(after)
}

pub(super) fn toggle_snapshot(
    entries: &[ConfigEntry],
    path: &str,
) -> Result<(Vec<ConfigEntry>, bool), String> {
    let mut entries = entries.to_vec();
    let enabled = {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.path == path)
            .ok_or_else(|| "未找到要切换的配置".to_string())?;
        entry.enabled = !entry.enabled;
        entry.enabled
    };
    Ok((normalize_entries(&entries), enabled))
}

pub(super) fn reorder_snapshot(
    entries: &[ConfigEntry],
    path: &str,
    target_index: i32,
) -> Result<Option<Vec<ConfigEntry>>, String> {
    let mut entries = sorted_entries(entries);
    let source_index = entries
        .iter()
        .position(|entry| entry.path == path)
        .ok_or_else(|| "未找到要重排的配置".to_string())?;
    if target_index < 0 || target_index as usize >= entries.len() {
        return Err("配置目标位置无效".to_string());
    }
    let target_index = target_index as usize;
    let enabled_count = entries.iter().filter(|entry| entry.enabled).count();
    let target_index = if entries[source_index].enabled {
        target_index.min(enabled_count.saturating_sub(1))
    } else {
        target_index.max(enabled_count).min(entries.len() - 1)
    };
    if source_index == target_index {
        return Ok(None);
    }
    let entry = entries.remove(source_index);
    entries.insert(target_index, entry);
    Ok(Some(assign_sequential_sort(entries)))
}

pub(super) fn build_entry(
    existing: Option<&ConfigEntry>,
    name: &str,
    source_type: SourceType,
    source_uri: &str,
    path: String,
    append_sort: i64,
) -> ConfigEntry {
    ConfigEntry {
        name: if name.trim().is_empty() {
            source::default_name_for_path(&path)
        } else {
            name.trim().to_string()
        },
        enabled: existing.map(|entry| entry.enabled).unwrap_or(false),
        source_type,
        source_uri: source_uri.to_string(),
        sort: existing.map(|entry| entry.sort).unwrap_or(append_sort),
        path,
    }
}

pub(super) fn remove_and_normalize(
    entries: &[ConfigEntry],
    path: &str,
) -> Result<(ConfigEntry, Vec<ConfigEntry>), String> {
    let removed = entries
        .iter()
        .find(|entry| entry.path == path)
        .cloned()
        .ok_or_else(|| "未找到要删除的配置".to_string())?;
    let remaining = entries
        .iter()
        .filter(|entry| entry.path != path)
        .cloned()
        .collect::<Vec<_>>();
    Ok((removed, normalize_entries(&remaining)))
}

pub(super) fn config_rows(entries: &[ConfigEntry]) -> Vec<ConfigRow> {
    sorted_entries(entries)
        .iter()
        .map(|entry| ConfigRow {
            name: display_name(entry).into(),
            enabled: entry.enabled,
            source_type: source::source_type_name(entry.source_type).into(),
            source_uri: entry.source_uri.clone().into(),
            sort: entry.sort as i32,
            path: entry.path.clone().into(),
        })
        .collect()
}

pub(super) fn sync_configs_from_app(window: &MainWindow, state: &SourceListState) {
    set_ui_model(window, state, &config::configs());
}

fn set_ui_model(window: &MainWindow, state: &SourceListState, entries: &[ConfigEntry]) {
    let model = window.global::<ConfigModel>();
    let rows = config_rows(entries);
    let enabled_count = rows.iter().filter(|row| row.enabled).count() as i32;
    let current = model.get_configs();
    if current
        .as_any()
        .downcast_ref::<VecModel<ConfigRow>>()
        .is_some()
    {
        ui::sync_vec_model(&current, rows);
    } else {
        model.set_configs(ModelRc::new(VecModel::from(rows)));
    }
    model.set_enabled_count(enabled_count);
    set_ui_state(window, state);
}

pub(super) fn set_ui_state(window: &MainWindow, state: &SourceListState) {
    let model = window.global::<ConfigModel>();
    model.set_loading(state.loading);
    model.set_busy(state.busy);
}
