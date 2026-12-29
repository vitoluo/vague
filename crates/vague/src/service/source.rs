// 页面共享源处理：读取、校验、名称回退、受限并发更新与通用页面状态管理。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::app_config::{self as config, SourceType};
use crate::config::crypto;
use crate::clash::core;
use crate::network::http;

const UPDATE_ALL_CONCURRENCY: usize = 4;

/// 配置页面共用的异步状态句柄。
#[derive(Debug)]
pub struct SourceListState {
    pub root: PathBuf,
    pub busy: bool,
}

pub type SharedSourceListState = Arc<Mutex<SourceListState>>;

/// 构造源列表页面共享状态。
pub fn new_list_state(root: PathBuf) -> SharedSourceListState {
    Arc::new(Mutex::new(SourceListState {
        root,
        busy: false,
    }))
}

/// 批量并发更新源条目所需的最小描述。
pub struct UpdateTarget {
    pub display_name: String,
    pub source_type: SourceType,
    pub source_uri: String,
    pub internal_path: PathBuf,
    pub enabled: bool,
}

/// 批量更新配置的结果与核心是否成功联动标记。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAllOutcome {
    pub result: Result<String, String>,
    pub core_changed: bool,
}

/// 打开平台文件选择器并校验所选路径为文件。
pub fn pick_yaml_file() -> Result<Option<PathBuf>, String> {
    let Some(path) = crate::desktop::pick_config_file() else {
        return Ok(None);
    };
    if !path.is_file() {
        return Err("选择的路径不是文件".to_string());
    }
    Ok(Some(path))
}

/// 将 YAML 解析校验移入阻塞线程池，避免占用 Tokio 异步工作线程。
pub async fn validate_yaml_async(content: String) -> Result<String, String> {
    crate::runtime::spawn_blocking(move || {
        validate_yaml(&content)?;
        Ok(content)
    })
    .await
    .map_err(|error| format!("校验 YAML 任务失败：{error}"))?
}

/// 读取远端/本地源并完成异步 YAML 校验。
pub async fn fetch_and_validate(
    source_type: SourceType,
    source_uri: &str,
) -> Result<String, String> {
    let content = read_source(source_type, source_uri).await?;
    validate_yaml_async(content).await
}

async fn update_single_target(
    semaphore: Arc<tokio::sync::Semaphore>,
    root: PathBuf,
    index: usize,
    target: UpdateTarget,
) -> (usize, String, bool, Result<(), String>) {
    let permit = semaphore
        .acquire_owned()
        .await
        .map_err(|error| format!("获取并发更新许可失败：{error}"));
    let result = match permit {
        Ok(_permit) => match fetch_and_validate(target.source_type, &target.source_uri).await {
            Ok(content) => {
                let internal_path = target.internal_path;
                crate::runtime::spawn_blocking(move || {
                    write_internal(&root, &internal_path, &content)
                })
                .await
                .map_err(|error| format!("更新写入任务失败：{error}"))
                .and_then(|result| result)
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    (index, target.display_name, target.enabled, result)
}

fn finalize_update_all_outcomes_with_enabled<FCore>(
    root: &Path,
    mut outcomes: Vec<(usize, String, Result<(), String>)>,
    enabled_updated: bool,
    on_core_changed: FCore,
) -> UpdateAllOutcome
where
    FCore: FnOnce(&Path) -> Result<(), String>,
{
    outcomes.sort_by_key(|(index, _, _)| *index);

    let mut failures = Vec::new();
    for (_, name, result) in outcomes {
        if let Err(error) = result {
            failures.push(format!("{name}：{error}"));
        }
    }

    let mut core_changed = false;
    if enabled_updated {
        match on_core_changed(root) {
            Ok(()) => core_changed = true,
            Err(error) => failures.push(format!("核心联动失败：{error}")),
        }
    }

    let result = if failures.is_empty() {
        Ok("已更新全部配置".to_string())
    } else {
        Err(format!("部分配置更新失败：{}", failures.join("；")))
    };
    UpdateAllOutcome {
        result,
        core_changed,
    }
}

async fn summarize_update_all_outcomes(
    root: PathBuf,
    mut join_set: tokio::task::JoinSet<(usize, String, bool, Result<(), String>)>,
) -> UpdateAllOutcome {
    let mut outcomes = Vec::new();
    let mut has_enabled = false;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((index, name, enabled, result)) => {
                if enabled && result.is_ok() {
                    has_enabled = true;
                }
                outcomes.push((index, name, result));
            }
            Err(error) => outcomes.push((
                usize::MAX,
                "并发任务".to_string(),
                Err(format!("任务异常结束：{error}")),
            )),
        }
    }
    let core_result = if has_enabled {
        let root_for_core = root.clone();
        crate::runtime::spawn_blocking(move || {
            core::on_config_changed(&root_for_core).map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("核心联动任务失败：{error}"))
        .and_then(|result| result)
    } else {
        Ok(())
    };
    finalize_update_all_outcomes_with_enabled(&root, outcomes, has_enabled, |_| core_result)
}

/// 受限并发更新多条配置源（按原顺序汇总错误），必要时仅联动核心一次。
pub async fn update_all_targets(root: PathBuf, targets: Vec<UpdateTarget>) -> UpdateAllOutcome {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(UPDATE_ALL_CONCURRENCY));
    let mut join_set = tokio::task::JoinSet::new();

    for (index, target) in targets.into_iter().enumerate() {
        let semaphore = Arc::clone(&semaphore);
        let root = root.clone();
        join_set.spawn(update_single_target(semaphore, root, index, target));
    }

    summarize_update_all_outcomes(root, join_set).await
}

/// 将表单中的来源类型转换为领域模型。
pub fn parse_source_type(value: &str) -> Result<SourceType, String> {
    match value {
        "http" => Ok(SourceType::Http),
        "file" => Ok(SourceType::File),
        "content" => Ok(SourceType::Content),
        _ => Err("配置类型必须是 http、file 或 content".to_string()),
    }
}

/// 校验配置列表中的 source-uri 唯一性；编辑当前项时排除自身。
pub fn ensure_unique_source_uri<'a, I>(
    entries: I,
    editing_path: &str,
    source_uri: &str,
) -> Result<(), String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let source_uri = source_uri.trim();
    let duplicated = entries.into_iter().any(|(path, existing_uri)| {
        let is_current = !editing_path.is_empty() && path == editing_path;
        !is_current && existing_uri.trim() == source_uri
    });
    if duplicated {
        Err("配置源地址已存在".to_string())
    } else {
        Ok(())
    }
}

/// 返回来源类型的稳定展示名称。
pub fn source_type_name(source_type: SourceType) -> &'static str {
    match source_type {
        SourceType::Http => "http",
        SourceType::File => "file",
        SourceType::Content => "content",
    }
}

/// 读取本地文件或 HTTP 来源。
pub async fn read_source(source_type: SourceType, source_uri: &str) -> Result<String, String> {
    match source_type {
        SourceType::File => {
            let source_uri = source_uri.to_string();
            crate::runtime::spawn_blocking(move || read_local_source_file(Path::new(&source_uri)))
                .await
                .map_err(|error| format!("读取源文件任务失败：{error}"))?
        }
        SourceType::Http => {
            if !(source_uri.starts_with("http://") || source_uri.starts_with("https://")) {
                return Err("HTTP 地址必须以 http:// 或 https:// 开头".to_string());
            }
            http::download_text(source_uri, Duration::from_secs(30))
                .await
                .map_err(|error| format!("HTTP 下载失败：{error}"))
        }
        SourceType::Content => Err("内容类型不支持从源地址读取".to_string()),
    }
}

/// 校验来源内容非空且根节点为 YAML 对象。
pub fn validate_yaml(content: &str) -> Result<(), String> {
    if content.trim().is_empty() {
        return Err("配置内容不能为空".to_string());
    }
    let value: serde_json::Value =
        serde_saphyr::from_str(content).map_err(|_| "YAML 解析失败".to_string())?;
    if !value.is_object() {
        return Err("配置内容必须是 YAML 对象".to_string());
    }
    Ok(())
}

pub use crate::config::app_config::{is_random_file_name, random_file_name, safe_internal_path};

/// 留空配置名称时按内部路径生成默认名称；非随机旧路径重新生成 16 位随机文件名以避免泄漏旧令牌。
pub fn default_name_for_path(path: &str) -> String {
    if let Some(file_name) = Path::new(path).file_name().and_then(|value| value.to_str())
        && is_random_file_name(file_name)
    {
        return file_name.to_string();
    }
    random_file_name()
}

/// 当配置名称为空时，仅从内部路径提取展示名称，避免暴露来源地址。
pub fn display_name_for_path(path: &str) -> String {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|value| value.to_str())
        .map_or("", str::trim);
    if file_name.is_empty() {
        "未命名配置".to_string()
    } else {
        file_name.to_string()
    }
}

/// 为指定内部目录生成不冲突的 16 位数字随机副本路径。
pub fn unique_internal_path(root: &Path, directory: &str) -> Result<PathBuf, String> {
    let directory = config::resolve_directory(root, directory)?;
    fs::create_dir_all(&directory).map_err(|error| format!("创建内部目录失败：{error}"))?;
    loop {
        let candidate = directory.join(random_file_name());
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
}

/// 将内部绝对路径转换为 app.yaml 使用的相对路径。
pub fn relative_internal_path(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

/// 原子写入加密后的内部副本。
pub fn write_internal(root: &Path, path: &Path, content: &str) -> Result<(), String> {
    let encrypted = crypto::encrypt(root, content)?;
    vague_common::fs::atomic_write_file(path, encrypted.as_bytes(), None)
        .map_err(|error| format!("写入内部副本失败：{error}"))
}

/// 读取并解密内部副本内容。
pub fn read_internal(root: &Path, path: &Path) -> Result<String, String> {
    let encrypted = fs::read_to_string(path).map_err(|error| format!("读取内部副本失败：{error}"))?;
    crypto::decrypt(root, &encrypted)
}

/// 删除内部副本；文件不存在时静默忽略并返回 `None`。
pub(crate) fn remove_internal_copy(path: &Path) -> Option<String> {
    match fs::remove_file(path) {
        Ok(()) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => Some(format!("删除内部副本失败：{error}")),
    }
}

/// 读取内部副本原始字节用于失败回滚。
pub(crate) fn backup_internal_bytes(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

/// 按新建或编辑语义回滚内部副本。
pub(crate) fn rollback_internal_copy(
    internal_path: &Path,
    is_edit: bool,
    previous_bytes: Option<&[u8]>,
) {
    if is_edit {
        if let Some(previous) = previous_bytes {
            let _ = vague_common::fs::atomic_write_file(internal_path, previous, None);
        }
    } else {
        let _ = fs::remove_file(internal_path);
    }
}

/// 读取本地源配置文件文本。
pub(crate) fn read_local_source_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("读取源文件失败：{error}"))
}

/// 原子写入本地源配置文件文本。
pub(crate) fn write_local_source_file(path: &Path, content: &str) -> Result<(), String> {
    vague_common::fs::atomic_write_file(path, content.as_bytes(), None)
        .map_err(|error| format!("写入源文件失败：{error}"))
}

#[cfg(test)]
#[path = "source_test.rs"]
mod tests;
