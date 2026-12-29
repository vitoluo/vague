// 配置源持久化与核心联动：启停、重排、保存、更新与删除。

use std::path::Path;

use crate::clash::core;
use crate::config::app_config::{self as config, ConfigEntry, SourceType};
use crate::consts::CONFIGS_DIR;
use crate::service::source;

use super::snapshot::{
    build_entry, enabled_order_changed, next_sort, remove_and_normalize, reorder_snapshot,
    toggle_snapshot,
};

pub(super) fn toggle_enabled_blocking(root: &Path, path: &str) -> (Result<String, String>, bool) {
    let configs = config::configs();
    let (updated, enabled) = match toggle_snapshot(&configs, path) {
        Ok(updated) => updated,
        Err(error) => return (Err(error), false),
    };
    if let Err(error) = config::try_update(|current| current.configs = updated) {
        return (Err(error), false);
    }
    match core::on_config_changed(root) {
        Ok(()) => {
            let msg = if enabled { "已启用配置" } else { "已禁用配置" };
            (Ok(msg.to_string()), true)
        }
        Err(error) => (Err(format!("配置已保存，但核心联动失败：{error}")), false),
    }
}

pub(super) fn reorder_blocking(
    root: &Path,
    path: &str,
    target: usize,
) -> (Result<String, String>, bool) {
    let configs = config::configs();
    let reordered = match reorder_snapshot(&configs, path, target) {
        Ok(reordered) => reordered,
        Err(error) => return (Err(error), false),
    };
    let Some(reordered) = reordered else {
        return (Ok("配置顺序未改变".to_string()), false);
    };
    let enabled_changed = enabled_order_changed(&configs, &reordered);
    if let Err(error) = config::try_update(|current| current.configs = reordered) {
        return (Err(error), false);
    }
    if !enabled_changed {
        return (Ok("配置顺序已更新".to_string()), false);
    }
    match core::on_config_changed(root) {
        Ok(()) => (Ok("配置顺序已更新".to_string()), true),
        Err(error) => (
            Err(format!("配置顺序已保存，但核心联动失败：{error}")),
            false,
        ),
    }
}

pub(super) fn delete_entry_outcome(
    root: &Path,
    path: &str,
) -> (Result<String, String>, bool, bool) {
    let configs = config::configs();
    let was_enabled = configs
        .iter()
        .any(|entry| entry.path == path && entry.enabled);
    let (entry, remaining) = match remove_and_normalize(&configs, path) {
        Ok(res) => res,
        Err(error) => return (Err(format!("删除配置失败：{error}")), false, false),
    };
    let target = match source::safe_internal_path(root, CONFIGS_DIR, &entry.path) {
        Ok(t) => t,
        Err(error) => return (Err(format!("删除配置失败：{error}")), false, false),
    };
    if let Err(error) = config::try_update(|current| current.configs = remaining) {
        return (Err(format!("删除配置失败：{error}")), false, false);
    }
    let remove_warning = source::remove_internal_copy(&target);
    if entry.enabled
        && let Err(error) = core::on_config_changed(root)
    {
        let message = match remove_warning {
            Some(warning) => format!("核心状态刷新失败（{error}），且{warning}"),
            None => format!("核心状态刷新失败：{error}"),
        };
        return (Err(format!("配置已删除，但{message}")), true, false);
    }
    match remove_warning {
        None => (Ok("配置已删除".to_string()), false, was_enabled),
        Some(warning) => (Err(format!("配置已删除，但{warning}")), true, was_enabled),
    }
}

pub(super) fn combine_update_all_outcome(
    outcome: source::UpdateAllOutcome,
    path_failures: &[String],
) -> (Result<String, String>, bool) {
    let core_changed = outcome.core_changed;
    let result = match (path_failures.is_empty(), outcome.result) {
        (true, result) => result,
        (false, Ok(_)) => Err(format!("部分配置更新失败：{}", path_failures.join("；"))),
        (false, Err(error)) => Err(format!("{error}；{}", path_failures.join("；"))),
    };
    (result, core_changed)
}

pub(super) async fn save_entry_async(
    root: &Path,
    editing_path: &str,
    name: &str,
    source_type: &str,
    source_uri: &str,
    inline_content: &str,
) -> Result<bool, String> {
    let source_type = source::parse_source_type(source_type)?;
    let (source_uri, content) = match source_type {
        SourceType::Content => {
            let content = source::validate_yaml_async(inline_content.to_string()).await?;
            (String::new(), content)
        }
        SourceType::File | SourceType::Http => {
            let source_uri = source_uri.trim();
            if source_uri.is_empty() {
                return Err("源地址不能为空".to_string());
            }
            let configs = config::configs();
            source::ensure_unique_source_uri(
                configs
                    .iter()
                    .map(|entry| (entry.path.as_str(), entry.source_uri.as_str())),
                editing_path,
                source_uri,
            )?;
            let content = source::fetch_and_validate(source_type, source_uri).await?;
            (source_uri.to_string(), content)
        }
    };
    let root = root.to_path_buf();
    let editing_path = editing_path.to_string();
    let name = name.to_string();
    crate::runtime::spawn_blocking(move || {
        save_entry_with_content(&root, &editing_path, &name, source_type, &source_uri, &content)
    })
    .await
    .map_err(|error| format!("保存配置任务失败：{error}"))?
}

fn save_entry_with_content(
    root: &Path,
    editing_path: &str,
    name: &str,
    source_type: SourceType,
    source_uri: &str,
    content: &str,
) -> Result<bool, String> {
    let configs = config::configs();
    let existing = if editing_path.is_empty() {
        None
    } else {
        Some(
            configs
                .iter()
                .find(|entry| entry.path == editing_path)
                .ok_or_else(|| "未找到要编辑的配置".to_string())?,
        )
    };
    let internal_path = match existing {
        Some(entry) => source::safe_internal_path(root, CONFIGS_DIR, &entry.path)?,
        None => source::unique_internal_path(root, CONFIGS_DIR)?,
    };
    let previous_bytes = existing.and_then(|_| source::backup_internal_bytes(&internal_path));
    source::write_internal(root, &internal_path, content)?;
    let entry = build_entry(
        existing,
        name,
        source_type,
        source_uri,
        source::relative_internal_path(root, &internal_path),
        next_sort(&configs),
    );
    let commit_result = config::try_update(|current| {
        if let Some(slot) = current
            .configs
            .iter_mut()
            .find(|item| item.path == editing_path && !editing_path.is_empty())
        {
            *slot = entry;
        } else {
            current.configs.push(entry);
        }
    });
    if let Err(error) = commit_result {
        source::rollback_internal_copy(
            &internal_path,
            existing.is_some(),
            previous_bytes.as_deref(),
        );
        return Err(error);
    }
    if existing.is_some_and(|entry| entry.enabled) {
        core::on_config_changed(root)
            .map_err(|error| format!("配置已保存，但核心联动失败：{error}"))?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) async fn update_entry_async(root: &Path, path: &str) -> (Result<(), String>, bool) {
    let Some(entry) = config::configs().into_iter().find(|item| item.path == path) else {
        return (Err("未找到要更新的配置".to_string()), false);
    };
    if entry.source_type == SourceType::Content {
        return (Err("内容类型配置无需更新".to_string()), false);
    }
    let content = match source::fetch_and_validate(entry.source_type, &entry.source_uri).await {
        Ok(content) => content,
        Err(error) => return (Err(error), false),
    };
    let root = root.to_path_buf();
    crate::runtime::spawn_blocking(move || update_entry_blocking(&root, &entry, &content))
        .await
        .unwrap_or_else(|error| (Err(format!("更新配置任务失败：{error}")), false))
}

/// 读取文件/内容类型配置的可编辑内容（文件类型直接读源文件，内容类型读内部副本）。
pub(super) fn load_editable_content_blocking(root: &Path, path: &str) -> Result<String, String> {
    let entry = config::configs()
        .into_iter()
        .find(|item| item.path == path)
        .ok_or_else(|| "未找到要编辑的配置".to_string())?;
    match entry.source_type {
        SourceType::File => source::read_local_source_file(Path::new(&entry.source_uri)),
        SourceType::Content => {
            let internal_path = source::safe_internal_path(root, CONFIGS_DIR, &entry.path)?;
            source::read_internal(root, &internal_path)
        }
        SourceType::Http => Err("HTTP 类型配置不支持直接编辑内容".to_string()),
    }
}

/// 保存文件/内容类型配置的内容修改（文件类型同时写回源文件与内部副本，内容类型写入内部副本）。
pub(super) fn save_editable_content_blocking(
    root: &Path,
    path: &str,
    content: &str,
) -> (Result<String, String>, bool) {
    if let Err(error) = source::validate_yaml(content) {
        return (Err(error), false);
    }
    let Some(entry) = config::configs().into_iter().find(|item| item.path == path) else {
        return (Err("未找到要编辑的配置".to_string()), false);
    };
    if entry.source_type == SourceType::Http {
        return (Err("HTTP 类型配置不支持直接编辑内容".to_string()), false);
    }
    let internal_path = match source::safe_internal_path(root, CONFIGS_DIR, &entry.path) {
        Ok(p) => p,
        Err(error) => return (Err(error), false),
    };
    if entry.source_type == SourceType::File
        && let Err(error) =
            source::write_local_source_file(Path::new(&entry.source_uri), content)
    {
        return (Err(error), false);
    }
    if let Err(error) = source::write_internal(root, &internal_path, content) {
        return (Err(error), false);
    }
    if entry.enabled {
        return match core::on_config_changed(root) {
            Ok(()) => (Ok("配置内容已保存".to_string()), true),
            Err(error) => (Err(format!("配置内容已保存，但核心联动失败：{error}")), false),
        };
    }
    (Ok("配置内容已保存".to_string()), false)
}

fn update_entry_blocking(root: &Path, entry: &ConfigEntry, content: &str) -> (Result<(), String>, bool) {
    let target = match source::safe_internal_path(root, CONFIGS_DIR, &entry.path) {
        Ok(target) => target,
        Err(error) => return (Err(error), false),
    };
    if let Err(error) = source::write_internal(root, &target, content) {
        return (Err(error), false);
    }
    if entry.enabled {
        return match core::on_config_changed(root) {
            Ok(()) => (Ok(()), true),
            Err(error) => (Err(format!("配置已更新，但核心联动失败：{error}")), false),
        };
    }
    (Ok(()), false)
}
