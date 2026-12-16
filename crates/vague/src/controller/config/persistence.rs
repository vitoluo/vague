use std::fs;
use std::path::Path;

use crate::app::config::{self, ConfigEntry, SourceType};
use crate::clash::core;
use crate::consts::CONFIGS_DIR;
use crate::controller::common::source;

use super::snapshot::{
    build_entry, enabled_order_changed, next_sort, remove_and_normalize, reorder_snapshot,
    toggle_snapshot,
};

pub(super) fn toggle_enabled_blocking(root: &Path, path: &str) -> (Result<String, String>, bool) {
    toggle_enabled_with(
        root,
        path,
        config::configs(),
        |updated| config::try_update(|current| current.configs = updated),
        |root| core::on_config_changed(root).map_err(|error| error.to_string()),
    )
}

pub(super) fn toggle_enabled_with<FCommit, FCore>(
    root: &Path,
    path: &str,
    configs: Vec<ConfigEntry>,
    commit: FCommit,
    on_core_changed: FCore,
) -> (Result<String, String>, bool)
where
    FCommit: FnOnce(Vec<ConfigEntry>) -> Result<(), String>,
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let (updated, enabled) = match toggle_snapshot(&configs, path) {
        Ok(updated) => updated,
        Err(error) => return (Err(error), false),
    };
    if let Err(error) = commit(updated) {
        return (Err(error), false);
    }
    match on_core_changed(root) {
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
    target: i32,
) -> (Result<String, String>, bool) {
    reorder_with(
        root,
        path,
        target,
        config::configs(),
        |reordered| config::try_update(|current| current.configs = reordered),
        |root| core::on_config_changed(root).map_err(|error| error.to_string()),
    )
}

pub(super) fn reorder_with<FCommit, FCore>(
    root: &Path,
    path: &str,
    target: i32,
    configs: Vec<ConfigEntry>,
    commit: FCommit,
    on_core_changed: FCore,
) -> (Result<String, String>, bool)
where
    FCommit: FnOnce(Vec<ConfigEntry>) -> Result<(), String>,
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let reordered = match reorder_snapshot(&configs, path, target) {
        Ok(reordered) => reordered,
        Err(error) => return (Err(error), false),
    };
    let Some(reordered) = reordered else {
        return (Ok("配置顺序未改变".to_string()), false);
    };
    let enabled_changed = enabled_order_changed(&configs, &reordered);
    if let Err(error) = commit(reordered) {
        return (Err(error), false);
    }
    if !enabled_changed {
        return (Ok("配置顺序已更新".to_string()), false);
    }
    match on_core_changed(root) {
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
    delete_entry_outcome_with(
        root,
        path,
        config::configs(),
        |remaining| config::try_update(|current| current.configs = remaining),
        |target| fs::remove_file(target),
        |root| core::on_config_changed(root).map_err(|error| error.to_string()),
    )
}

pub(super) fn delete_entry_outcome_with<FCommit, FRemove, FCore>(
    root: &Path,
    path: &str,
    configs: Vec<ConfigEntry>,
    commit_metadata: FCommit,
    remove_file: FRemove,
    on_core_changed: FCore,
) -> (Result<String, String>, bool, bool)
where
    FCommit: FnOnce(Vec<ConfigEntry>) -> Result<(), String>,
    FRemove: FnOnce(&Path) -> std::io::Result<()>,
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let was_enabled = configs
        .iter()
        .any(|entry| entry.path == path && entry.enabled);
    match delete_entry_with(
        root,
        path,
        configs,
        commit_metadata,
        remove_file,
        on_core_changed,
    ) {
        Ok(None) => (Ok("配置已删除".to_string()), false, was_enabled),
        Ok(Some(warning)) => (Err(format!("配置已删除，但{warning}")), true, was_enabled),
        Err((metadata_committed, error)) => (
            Err(format!("删除配置失败：{error}")),
            metadata_committed,
            false,
        ),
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
) -> Result<bool, String> {
    let source_type = source::parse_source_type(source_type)?;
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

    let root = root.to_path_buf();
    let editing_path = editing_path.to_string();
    let name = name.to_string();
    let source_uri = source_uri.to_string();
    crate::runtime::spawn_blocking(move || {
        save_entry_with_content(
            &root,
            &editing_path,
            &name,
            source_type,
            &source_uri,
            &content,
        )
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
    save_entry_with(
        root,
        editing_path,
        name,
        source_type,
        source_uri,
        content,
        config::configs(),
        |editing_path, entry| {
            config::try_update(|current| {
                if let Some(index) = current
                    .configs
                    .iter()
                    .position(|current| current.path == editing_path && !editing_path.is_empty())
                {
                    current.configs[index] = entry;
                } else {
                    current.configs.push(entry);
                }
            })
        },
        |root| core::on_config_changed(root).map_err(|error| error.to_string()),
    )
}

fn rollback_internal_copy(internal_path: &Path, is_edit: bool, previous_bytes: Option<&[u8]>) {
    if is_edit {
        if let Some(previous) = previous_bytes
            && let Err(rollback_err) = vague_common::fs::atomic_write_file(internal_path, previous)
        {
            crate::log::error(format_args!(
                "回滚编辑配置副本失败 {}: {rollback_err}",
                internal_path.display()
            ));
        }
    } else if let Err(rollback_err) = fs::remove_file(internal_path)
        && rollback_err.kind() != std::io::ErrorKind::NotFound
    {
        crate::log::error(format_args!(
            "回滚删除新建配置副本失败 {}: {rollback_err}",
            internal_path.display()
        ));
    }
}

fn find_existing_entry<'a>(
    configs: &'a [ConfigEntry],
    editing_path: &str,
) -> Result<Option<&'a ConfigEntry>, String> {
    if editing_path.is_empty() {
        return Ok(None);
    }
    configs
        .iter()
        .find(|entry| entry.path == editing_path)
        .ok_or_else(|| "未找到要编辑的配置".to_string())
        .map(Some)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn save_entry_with<FCommit, FCore>(
    root: &Path,
    editing_path: &str,
    name: &str,
    source_type: SourceType,
    source_uri: &str,
    content: &str,
    configs: Vec<ConfigEntry>,
    commit_metadata: FCommit,
    on_core_changed: FCore,
) -> Result<bool, String>
where
    FCommit: FnOnce(&str, ConfigEntry) -> Result<(), String>,
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let existing = find_existing_entry(&configs, editing_path)?;
    let internal_path = match existing {
        Some(entry) => source::safe_internal_path(root, CONFIGS_DIR, &entry.path)?,
        None => source::unique_internal_path(root, CONFIGS_DIR)?,
    };
    let previous_bytes = existing.and_then(|_| fs::read(&internal_path).ok());

    source::write_internal(root, &internal_path, content)?;

    let entry = build_entry(
        existing,
        name,
        source_type,
        source_uri,
        source::relative_internal_path(root, &internal_path),
        next_sort(&configs),
    );
    if let Err(error) = commit_metadata(editing_path, entry) {
        rollback_internal_copy(
            &internal_path,
            existing.is_some(),
            previous_bytes.as_deref(),
        );
        return Err(error);
    }

    if existing.map(|entry| entry.enabled).unwrap_or(false) {
        on_core_changed(root).map_err(|error| format!("配置已保存，但核心联动失败：{error}"))?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) async fn update_entry_async(root: &Path, path: &str) -> (Result<(), String>, bool) {
    let entry = match config::configs()
        .into_iter()
        .find(|entry| entry.path == path)
    {
        Some(entry) => entry,
        None => return (Err("未找到要更新的配置".to_string()), false),
    };
    let content = match source::fetch_and_validate(entry.source_type, &entry.source_uri).await {
        Ok(content) => content,
        Err(error) => return (Err(error), false),
    };
    let root = root.to_path_buf();
    crate::runtime::spawn_blocking(move || update_entry_with_content(&root, &entry, &content))
        .await
        .unwrap_or_else(|error| (Err(format!("更新配置任务失败：{error}")), false))
}

fn update_entry_with_content(
    root: &Path,
    entry: &ConfigEntry,
    content: &str,
) -> (Result<(), String>, bool) {
    update_entry_with(root, entry, content, |root| {
        core::on_config_changed(root).map_err(|error| error.to_string())
    })
}

pub(super) fn update_entry_with<FCore>(
    root: &Path,
    entry: &ConfigEntry,
    content: &str,
    on_core_changed: FCore,
) -> (Result<(), String>, bool)
where
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let target = match source::safe_internal_path(root, CONFIGS_DIR, &entry.path) {
        Ok(target) => target,
        Err(error) => return (Err(error), false),
    };
    if let Err(error) = source::write_internal(root, &target, content) {
        return (Err(error), false);
    }
    if entry.enabled {
        return match on_core_changed(root) {
            Ok(()) => (Ok(()), true),
            Err(error) => (Err(format!("配置已更新，但核心联动失败：{error}")), false),
        };
    }
    (Ok(()), false)
}

pub(super) fn delete_entry_with<FCommit, FRemove, FCore>(
    root: &Path,
    path: &str,
    configs: Vec<ConfigEntry>,
    commit_metadata: FCommit,
    remove_file: FRemove,
    on_core_changed: FCore,
) -> Result<Option<String>, (bool, String)>
where
    FCommit: FnOnce(Vec<ConfigEntry>) -> Result<(), String>,
    FRemove: FnOnce(&Path) -> std::io::Result<()>,
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    let (entry, remaining) = remove_and_normalize(&configs, path).map_err(|err| (false, err))?;
    let target =
        source::safe_internal_path(root, CONFIGS_DIR, &entry.path).map_err(|err| (false, err))?;
    commit_metadata(remaining).map_err(|err| (false, err))?;

    let remove_warning = match remove_file(&target) {
        Ok(()) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            crate::log::warning(format_args!(
                "删除配置内部副本失败 {}: {error}",
                target.display()
            ));
            Some(format!("删除内部副本失败：{error}"))
        }
    };

    if entry.enabled {
        on_core_changed(root).map_err(|error| {
            let message = match &remove_warning {
                Some(warning) => format!("核心状态刷新失败（{error}），且{warning}"),
                None => format!("核心状态刷新失败：{error}"),
            };
            (true, message)
        })?;
    }

    Ok(remove_warning)
}
