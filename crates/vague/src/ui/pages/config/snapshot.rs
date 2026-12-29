// 配置条目排序、启停切换、重排与规范化快照操作（无 Slint 依赖，避免越界索引）。

use crate::config::app_config::{ConfigEntry, SourceType};
use crate::service::source;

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
    target_index: usize,
) -> Result<Option<Vec<ConfigEntry>>, String> {
    let mut entries = sorted_entries(entries);
    let source_index = entries
        .iter()
        .position(|entry| entry.path == path)
        .ok_or_else(|| "未找到要重排的配置".to_string())?;
    if target_index >= entries.len() {
        return Err("配置目标位置无效".to_string());
    }
    let clamped_target = super::card::clamp_drag_target(&entries, source_index, target_index);
    if source_index == clamped_target {
        return Ok(None);
    }
    let entry = entries.remove(source_index);
    entries.insert(clamped_target, entry);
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
        enabled: existing.is_some_and(|entry| entry.enabled),
        source_type,
        source_uri: source_uri.to_string(),
        sort: existing.map_or(append_sort, |entry| entry.sort),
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
