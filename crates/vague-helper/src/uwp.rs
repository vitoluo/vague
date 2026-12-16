use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vague_platform::uwp::{AppContainer, LoopbackSid};

fn deduplicate_sids(entries: Vec<LoopbackSid>) -> Vec<LoopbackSid> {
    let mut unique = Vec::with_capacity(entries.len());
    for entry in entries {
        if unique
            .iter()
            .all(|current: &LoopbackSid| current.sid != entry.sid)
        {
            unique.push(entry);
        }
    }
    unique
}

fn apply_changes(
    current: &[LoopbackSid],
    containers: &[AppContainer],
    changes: &[(String, bool)],
) -> Result<Vec<LoopbackSid>, String> {
    let initial = deduplicate_sids(current.to_vec());
    let mut result = initial.clone();
    for (package, enabled) in changes {
        let package = package.trim();
        if package.is_empty() {
            return Err("UWP 包族名称不能为空".to_string());
        }
        let app = containers
            .iter()
            .find(|app| app.package_family_name == package)
            .ok_or_else(|| format!("未找到 UWP 包族名：{package}"))?;
        let attributes = initial
            .iter()
            .find(|entry| entry.sid == app.sid)
            .map(|entry| entry.attributes)
            .unwrap_or(0);
        result.retain(|entry| entry.sid != app.sid);
        if *enabled {
            result.push(LoopbackSid {
                sid: app.sid.clone(),
                attributes,
            });
        }
    }
    Ok(deduplicate_sids(result))
}

fn serialize_changes(changes: &[(String, bool)]) -> Result<String, String> {
    serde_json::to_string(changes).map_err(|error| format!("序列化 UWP 变更失败：{error}"))
}

fn deserialize_changes(value: &str) -> Result<Vec<(String, bool)>, String> {
    serde_json::from_str(value).map_err(|error| format!("解析提权 UWP 变更失败：{error}"))
}

fn encode_argument(value: &str) -> String {
    value
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn decode_argument(value: &str) -> Result<String, String> {
    if !value.is_ascii() || !value.len().is_multiple_of(2) {
        return Err("提权 UWP 参数长度无效".to_string());
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| "提权 UWP 参数不是有效十六进制".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    String::from_utf8(bytes).map_err(|_| "提权 UWP 参数不是有效 UTF-8".to_string())
}

fn result_temp_path(path: &Path) -> PathBuf {
    let mut temp_path = path.to_path_buf();
    temp_path.set_extension("tmp");
    temp_path
}

fn write_result(path: &Path, result: &Result<(), String>) -> Result<(), String> {
    let value = match result {
        Ok(()) => "ok\n".to_string(),
        Err(error) => format!("error\n{error}"),
    };
    let temp = result_temp_path(path);
    fs::write(&temp, value).map_err(|error| format!("写入提权 UWP 结果失败：{error}"))?;
    fs::rename(temp, path).map_err(|error| format!("提交提权 UWP 结果失败：{error}"))
}

fn cleanup_result(path: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    for target in [path.to_path_buf(), result_temp_path(path)] {
        if let Err(error) = fs::remove_file(&target)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(format!("删除 {} 失败：{error}", target.display()));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn read_result(path: &Path) -> Result<(), String> {
    let value = fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "提权 UWP helper 未返回结果".to_string()
        } else {
            format!("读取提权 UWP 结果失败：{error}")
        }
    })?;
    let normalized = value.trim_end_matches(['\r', '\n']);
    if normalized == "ok" {
        Ok(())
    } else if let Some(error) = value.strip_prefix("error\n") {
        let error = error.trim_end_matches(['\r', '\n']);
        Err(if error.trim().is_empty() {
            "提权 UWP helper 返回未知错误".to_string()
        } else {
            error.to_string()
        })
    } else {
        Err("提权 UWP helper 返回格式无效".to_string())
    }
}

fn new_result_path() -> Result<PathBuf, String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("获取提权 UWP 请求时间失败：{error}"))?
        .as_nanos();
    let token = rand::random::<u64>();
    let mut path = std::env::temp_dir();
    path.push(format!(
        "vague-uwp-{}-{timestamp:x}-{token:x}.result",
        std::process::id()
    ));
    Ok(path)
}

fn set_elevated(changes: &[(String, bool)]) -> Result<(), String> {
    use crate::UwpTaskArgs;
    let payload = serialize_changes(changes)?;
    let result_path = new_result_path()?;
    let result = (|| {
        let current =
            std::env::current_exe().map_err(|error| format!("获取当前程序路径失败：{error}"))?;
        let helper = crate::launch::resolve_helper_executable_path(&current)
            .map_err(|error| format!("解析固定 helper 路径失败：{error}"))?;
        if !helper.is_file() {
            return Err(format!("固定 helper 不存在：{}", helper.display()));
        }
        let task = UwpTaskArgs::new(encode_argument(&payload), result_path.clone())
            .map_err(|error| format!("构造固定 UWP 任务失败：{error}"))?;
        vague_platform::elevation::run_elevated(&helper, &task.to_arguments())
            .map_err(crate::launch::map_elevation_error)
            .map_err(map_elevation_error)?;
        read_result(&result_path)
    })();
    let cleanup = cleanup_result(&result_path);
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(format!("清理提权 UWP 结果失败：{error}")),
        (Err(error), Err(cleanup)) => Err(format!("{error}；同时清理提权 UWP 结果失败：{cleanup}")),
    }
}

fn map_elevation_error(error: crate::LaunchError) -> String {
    if error == crate::LaunchError::UserCancelled {
        "用户取消了 UWP 管理员权限请求".to_string()
    } else {
        format!("请求 UWP 管理员权限失败：{error}")
    }
}

pub(crate) fn run_uwp_helper_task(args: &crate::UwpTaskArgs) -> Result<(), String> {
    let result = decode_argument(args.payload())
        .and_then(|payload| deserialize_changes(&payload))
        .and_then(|changes| set_batch_impl(&changes));
    write_result(args.result_path(), &result)
}

fn set_batch_impl(changes: &[(String, bool)]) -> Result<(), String> {
    if changes.is_empty() {
        return Ok(());
    }
    let containers =
        vague_platform::uwp::enumerate_app_containers().map_err(|error| error.to_string())?;
    let current = deduplicate_sids(
        vague_platform::uwp::get_loopback_sids().map_err(|error| error.to_string())?,
    );
    let next = apply_changes(&current, &containers, changes)?;
    vague_platform::uwp::set_loopback_sids(&next).map_err(|error| error.to_string())
}

pub fn set_uwp_loopback_batch(changes: &[(String, bool)]) -> Result<(), String> {
    if changes.is_empty() {
        return Ok(());
    }
    if vague_platform::elevation::is_elevated() {
        set_batch_impl(changes)
    } else {
        set_elevated(changes)
    }
}

#[cfg(test)]
#[path = "uwp_test.rs"]
mod tests;
