use vague_common::consts::{
    UWP_EXIT_ENUM_FAILED, UWP_EXIT_GET_LOOPBACK_FAILED, UWP_EXIT_PACKAGE_NOT_FOUND,
    UWP_EXIT_PAYLOAD_INVALID, UWP_EXIT_SET_LOOPBACK_FAILED,
};
use vague_platform::uwp::{AppContainer, LoopbackSid};

use crate::args::UwpTaskArgs;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UwpError {
    pub(crate) code: u8,
    pub(crate) message: String,
}

impl UwpError {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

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
) -> Result<Vec<LoopbackSid>, UwpError> {
    let initial = deduplicate_sids(current.to_vec());
    let mut result = initial.clone();
    for (package, enabled) in changes {
        let package = package.trim();
        if package.is_empty() {
            return Err(UwpError::new(
                UWP_EXIT_PAYLOAD_INVALID,
                "提权 UWP 包族名不能为空",
            ));
        }
        let app = containers
            .iter()
            .find(|app| app.package_family_name == package)
            .ok_or_else(|| {
                UwpError::new(
                    UWP_EXIT_PACKAGE_NOT_FOUND,
                    format!("未找到 UWP 包族名：{package}"),
                )
            })?;
        let attributes = initial
            .iter()
            .find(|entry| entry.sid == app.sid)
            .map_or(0, |entry| entry.attributes);
        result.retain(|entry| entry.sid != app.sid);
        if *enabled {
            result.push(LoopbackSid {
                sid: app.sid.clone(),
                attributes,
            });
        }
    }
    Ok(result)
}

fn deserialize_changes(value: &str) -> Result<Vec<(String, bool)>, UwpError> {
    serde_json::from_str(value)
        .map_err(|error| UwpError::new(UWP_EXIT_PAYLOAD_INVALID, format!("解析提权 UWP 变更失败：{error}")))
}

fn decode_argument(value: &str) -> Result<String, UwpError> {
    if !value.is_ascii() || !value.len().is_multiple_of(2) {
        return Err(UwpError::new(
            UWP_EXIT_PAYLOAD_INVALID,
            "提权 UWP 参数长度无效",
        ));
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|index| {
            let chunk = value
                .get(index..index + 2)
                .ok_or_else(|| UwpError::new(UWP_EXIT_PAYLOAD_INVALID, "提权 UWP 参数长度无效"))?;
            u8::from_str_radix(chunk, 16)
                .map_err(|_| UwpError::new(UWP_EXIT_PAYLOAD_INVALID, "提权 UWP 参数不是有效十六进制"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    String::from_utf8(bytes)
        .map_err(|_| UwpError::new(UWP_EXIT_PAYLOAD_INVALID, "提权 UWP 参数不是有效 UTF-8"))
}

pub(crate) fn run_uwp_helper_task(args: &UwpTaskArgs) -> Result<(), UwpError> {
    let payload = decode_argument(args.payload())?;
    let changes = deserialize_changes(&payload)?;
    set_batch_impl(&changes)
}

fn set_batch_impl(changes: &[(String, bool)]) -> Result<(), UwpError> {
    if changes.is_empty() {
        return Ok(());
    }
    let containers = vague_platform::uwp::enumerate_app_containers()
        .map_err(|error| UwpError::new(UWP_EXIT_ENUM_FAILED, error.to_string()))?;
    let current = vague_platform::uwp::get_loopback_sids()
        .map_err(|error| UwpError::new(UWP_EXIT_GET_LOOPBACK_FAILED, error.to_string()))?;
    let next = apply_changes(&current, &containers, changes)?;
    vague_platform::uwp::set_loopback_sids(&next)
        .map_err(|error| UwpError::new(UWP_EXIT_SET_LOOPBACK_FAILED, error.to_string()))
}

#[cfg(test)]
#[path = "uwp_test.rs"]
mod tests;
