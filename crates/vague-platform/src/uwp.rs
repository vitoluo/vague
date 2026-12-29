use std::{ffi::c_void, ptr, slice};

use self::uwp_api::{
    ERROR_SUCCESS, FirewallApi, IndirectStringLoader, NETISO_FLAG_FORCE_COMPUTE_BINARIES,
    SidAndAttributes,
};

#[path = "windows/uwp_api.rs"]
mod uwp_api;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppContainer {
    pub display_name: Option<String>,
    pub package_full_name: String,
    pub package_family_name: String,
    pub sid: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoopbackSid {
    pub sid: Vec<u8>,
    pub attributes: u32,
}

/// 解析 Windows 间接本地化字符串，并在解析器存活期间复用系统库句柄。
pub struct IndirectStringResolver {
    loader: IndirectStringLoader,
}

impl IndirectStringResolver {
    pub fn new() -> Self {
        Self {
            loader: IndirectStringLoader::load(),
        }
    }

    pub fn resolve(&self, value: &str) -> Option<String> {
        self.loader.resolve(value)
    }
}

impl Default for IndirectStringResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// 枚举系统当前用户可见的原生应用容器。
pub fn enumerate_app_containers() -> Result<Vec<AppContainer>, std::io::Error> {
    let api = FirewallApi::load()?;
    enumerate(&api)
}

/// 获取系统当前的应用容器回环豁免 SID。
pub fn get_loopback_sids() -> Result<Vec<LoopbackSid>, std::io::Error> {
    let api = FirewallApi::load()?;
    let mut count = 0;
    let mut sids = ptr::null_mut();
    // SAFETY: `count` 与 `sids` 为当前栈帧独占的可写输出变量。
    let code = unsafe { api.get_app_container_config(&mut count, &mut sids) };
    if code != ERROR_SUCCESS {
        return Err(io_error(uwp_api::format_network_isolation_error(
            "NetworkIsolationGetAppContainerConfig",
            code,
        )));
    }
    if count > 0 && sids.is_null() {
        return Err(io_error("系统返回空 SID 数组"));
    }
    let entries = if sids.is_null() {
        Ok(Vec::new())
    } else {
        // SAFETY: `sids` 与 `count` 由本次成功的 `GetAppContainerConfig` 返回，且在释放前保持有效。
        unsafe { slice::from_raw_parts(sids, count as usize) }
            .iter()
            .map(|entry| {
                Ok(LoopbackSid {
                    // SAFETY: `entry` 来自当前存活数组，SID 在调用 `free_loopback_sid_config` 前有效。
                    sid: unsafe { uwp_api::copy_sid(entry.sid) }?,
                    attributes: entry.attributes,
                })
            })
            .collect()
    };
    let cleanup = if sids.is_null() {
        Ok(())
    } else {
        // SAFETY: `sids` 为本次成功的 `GetAppContainerConfig` 返回且尚未释放的进程堆数组，`count` 与其一致。
        unsafe { uwp_api::free_loopback_sid_config(count, sids) }
    };
    merge_result(entries, cleanup)
}

/// 原样写入应用容器回环豁免 SID 配置。
pub fn set_loopback_sids(entries: &[LoopbackSid]) -> Result<(), std::io::Error> {
    let count =
        u32::try_from(entries.len()).map_err(|_| io_error("SID 数量超过 Windows API 上限"))?;
    let sid_storage = entries
        .iter()
        .map(|entry| sid_words(&entry.sid))
        .collect::<Vec<_>>();
    let sid_attributes = sid_storage
        .iter()
        .zip(entries)
        .map(|(sid, entry)| SidAndAttributes {
            sid: sid.as_ptr() as *mut c_void,
            attributes: entry.attributes,
        })
        .collect::<Vec<_>>();
    let pointer = if sid_attributes.is_empty() {
        ptr::null()
    } else {
        sid_attributes.as_ptr()
    };

    let api = FirewallApi::load()?;
    // SAFETY: `sid_storage` 与 `sid_attributes` 在本次调用期间存活，各 SID 来自系统枚举或既有配置并按 `u32` 对齐；`count == 0` 时传空指针。
    let code = unsafe { api.set_app_container_config(count, pointer) };
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io_error(uwp_api::format_network_isolation_error(
            "NetworkIsolationSetAppContainerConfig",
            code,
        )))
    }
}

fn sid_words(sid: &[u8]) -> Vec<u32> {
    let (chunks, _) = sid.as_chunks::<4>();
    chunks.iter().copied().map(u32::from_ne_bytes).collect()
}

fn enumerate(api: &FirewallApi) -> Result<Vec<AppContainer>, std::io::Error> {
    let mut last_error = None;
    for flags in [NETISO_FLAG_FORCE_COMPUTE_BINARIES, 0] {
        let mut count = 0;
        let mut containers = ptr::null_mut();
        // SAFETY: `count` 与 `containers` 为当前栈帧独占的可写输出变量。
        let code = unsafe { api.enum_app_containers(flags, &mut count, &mut containers) };
        if code != ERROR_SUCCESS {
            last_error = Some(uwp_api::format_network_isolation_error(
                "NetworkIsolationEnumAppContainers",
                code,
            ));
            if flags != 0 && uwp_api::is_access_denied(code) {
                continue;
            }
            break;
        }
        if count > 0 && containers.is_null() {
            return Err(io_error("系统返回空应用容器数组"));
        }

        let items = if containers.is_null() {
            Ok(Vec::new())
        } else {
            // SAFETY: `containers` 与 `count` 来自本次成功的枚举调用，在 `free_app_containers` 前保持有效。
            unsafe { slice::from_raw_parts(containers, count as usize) }
                .iter()
                .map(|container| {
                    // SAFETY: 字符串指针来自当前存活容器数组，Windows API 保证其 NUL 终止。
                    let package_family_name =
                        unsafe { uwp_api::read_utf16(container.app_container_name) }
                            .ok_or_else(|| io_error("应用容器缺少有效名称"))?;
                    // SAFETY: 同一存活容器数组内的 NUL 终止 UTF-16 字段。
                    let package_full_name =
                        unsafe { uwp_api::read_utf16(container.package_full_name) }
                            .unwrap_or_default();
                    // SAFETY: 同一存活容器数组内的 NUL 终止 UTF-16 字段。
                    let display_name = unsafe { uwp_api::read_utf16(container.display_name) };
                    // SAFETY: SID 指针来自当前存活容器数组，拷贝在释放数组前完成。
                    let sid = unsafe { uwp_api::copy_sid(container.app_container_sid) }?;
                    Ok(AppContainer {
                        display_name,
                        package_full_name,
                        package_family_name,
                        sid,
                    })
                })
                .collect()
        };
        let cleanup = if containers.is_null() {
            Ok(())
        } else {
            // SAFETY: `containers` 为本次枚举调用返回且尚未释放的数组。
            let code = unsafe { api.free_app_containers(containers) };
            if uwp_api::free_app_containers_succeeded(code) {
                Ok(())
            } else {
                Err(io_error(uwp_api::format_network_isolation_error(
                    "NetworkIsolationFreeAppContainers",
                    code,
                )))
            }
        };
        return merge_result(items, cleanup);
    }
    Err(io_error(
        last_error.unwrap_or_else(|| "枚举应用容器失败".to_owned()),
    ))
}

fn merge_result<T>(
    result: Result<T, std::io::Error>,
    cleanup: Result<(), std::io::Error>,
) -> Result<T, std::io::Error> {
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup_error)) => Err(std::io::Error::other(format!(
            "{error}；同时清理原生资源失败：{cleanup_error}"
        ))),
    }
}

fn io_error(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

#[cfg(test)]
#[path = "uwp_test.rs"]
mod tests;
