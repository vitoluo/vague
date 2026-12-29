// Windows UWP 网络隔离 API 的最小 FFI 封装。

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapFree};

pub(super) const ERROR_SUCCESS: u32 = 0;
pub(super) const ERROR_ACCESS_DENIED: u32 = 5;
pub(super) const HRESULT_ACCESS_DENIED: u32 = 0x8007_0005;
pub(super) const NETISO_FLAG_FORCE_COMPUTE_BINARIES: u32 = 1;
const FREE_APP_CONTAINERS_BOOL_SUCCESS: u32 = 1;
const MAX_UTF16_LENGTH: usize = 32_768;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SidAndAttributes {
    pub(super) sid: *mut c_void,
    pub(super) attributes: u32,
}

#[repr(C)]
#[allow(dead_code, reason = "与 Windows INET_FIREWALL_AC_CAPABILITIES ABI 布局严格对齐")]
pub(super) struct InetFirewallAcCapabilities {
    pub(super) count: u32,
    pub(super) capabilities: *mut c_void,
}

#[repr(C)]
#[allow(dead_code, reason = "与 Windows INET_FIREWALL_AC_BINARIES ABI 布局严格对齐")]
pub(super) struct InetFirewallAcBinaries {
    pub(super) count: u32,
    pub(super) binaries: *mut c_void,
}

#[repr(C)]
#[allow(dead_code, reason = "与 Windows INET_FIREWALL_APP_CONTAINER ABI 布局严格对齐")]
pub(super) struct InetFirewallAppContainer {
    pub(super) app_container_sid: *mut c_void,
    pub(super) user_sid: *mut c_void,
    pub(super) app_container_name: *mut u16,
    pub(super) display_name: *mut u16,
    pub(super) description: *mut u16,
    pub(super) capabilities: InetFirewallAcCapabilities,
    pub(super) binaries: InetFirewallAcBinaries,
    pub(super) working_directory: *mut u16,
    pub(super) package_full_name: *mut u16,
}

type EnumAppContainersFn =
    unsafe extern "system" fn(u32, *mut u32, *mut *mut InetFirewallAppContainer) -> u32;
type FreeAppContainersFn = unsafe extern "system" fn(*mut InetFirewallAppContainer) -> u32;
type GetAppContainerConfigFn =
    unsafe extern "system" fn(*mut u32, *mut *mut SidAndAttributes) -> u32;
type SetAppContainerConfigFn = unsafe extern "system" fn(u32, *const SidAndAttributes) -> u32;
type LoadIndirectStringFn =
    unsafe extern "system" fn(*const u16, *mut u16, u32, *mut *mut c_void) -> i32;

pub(super) struct FirewallApi {
    module: HMODULE,
    enum_app_containers_fn: EnumAppContainersFn,
    free_app_containers_fn: FreeAppContainersFn,
    get_app_container_config_fn: GetAppContainerConfigFn,
    set_app_container_config_fn: SetAppContainerConfigFn,
}

impl FirewallApi {
    pub(super) fn load() -> io::Result<Self> {
        let library_name = "FirewallAPI.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `library_name` 为以 NUL 结尾的 UTF-16 字符串，返回的模块句柄在 `Drop` 中释放。
        let module = unsafe { LoadLibraryW(library_name.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::other("加载 FirewallAPI.dll 失败"));
        }

        let result = (|| {
            macro_rules! load_proc {
                ($name:literal, $function_type:ty) => {{
                    // SAFETY: `module` 已由 `LoadLibraryW` 成功加载，导出名以 NUL 结尾且为 ASCII。
                    let Some(address) = (unsafe {
                        GetProcAddress(module, concat!($name, "\0").as_ptr())
                    }) else {
                        return Err(io::Error::other(format!(
                            "FirewallAPI.dll 缺少导出函数：{}",
                            $name
                        )));
                    };
                    // SAFETY: `GetProcAddress` 返回非空函数指针，目标函数签名与 Windows 导出 ABI 一致。
                    unsafe {
                        std::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            $function_type,
                        >(address)
                    }
                }};
            }

            Ok(Self {
                module,
                enum_app_containers_fn: load_proc!(
                    "NetworkIsolationEnumAppContainers",
                    EnumAppContainersFn
                ),
                free_app_containers_fn: load_proc!(
                    "NetworkIsolationFreeAppContainers",
                    FreeAppContainersFn
                ),
                get_app_container_config_fn: load_proc!(
                    "NetworkIsolationGetAppContainerConfig",
                    GetAppContainerConfigFn
                ),
                set_app_container_config_fn: load_proc!(
                    "NetworkIsolationSetAppContainerConfig",
                    SetAppContainerConfigFn
                ),
            })
        })();

        match result {
            Ok(api) => Ok(api),
            // SAFETY: `module` 为本函数刚成功加载且不再使用的 `HMODULE` 句柄。
            Err(error) => match unsafe { free_library(module) } {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(io::Error::other(format!(
                    "{error}；同时释放 FirewallAPI.dll 失败：{cleanup_error}"
                ))),
            },
        }
    }

    /// # Safety
    /// `count` 与 `containers` 必须指向本次调用期间有效且可写的输出空间。
    pub(super) unsafe fn enum_app_containers(
        &self,
        flags: u32,
        count: *mut u32,
        containers: *mut *mut InetFirewallAppContainer,
    ) -> u32 {
        // SAFETY: 函数指针来自已加载的 `FirewallAPI.dll`，参数有效性由调用方按 `# Safety` 契约保证。
        unsafe { (self.enum_app_containers_fn)(flags, count, containers) }
    }

    /// # Safety
    /// `containers` 必须为空指针，或为本 API 枚举函数返回且尚未释放的数组。
    pub(super) unsafe fn free_app_containers(
        &self,
        containers: *mut InetFirewallAppContainer,
    ) -> u32 {
        // SAFETY: 函数指针来自已加载的 `FirewallAPI.dll`，`containers` 所有权契约由调用方保证。
        unsafe { (self.free_app_containers_fn)(containers) }
    }

    /// # Safety
    /// `count` 与 `sids` 必须指向本次调用期间有效且可写的输出空间。
    pub(super) unsafe fn get_app_container_config(
        &self,
        count: *mut u32,
        sids: *mut *mut SidAndAttributes,
    ) -> u32 {
        // SAFETY: 函数指针来自已加载的 `FirewallAPI.dll`，输出指针有效性由调用方保证。
        unsafe { (self.get_app_container_config_fn)(count, sids) }
    }

    /// # Safety
    /// 当 `count` 非零时，`sids` 必须指向 `count` 个有效条目，且各 SID 在 Windows API 返回前
    /// 保持可读；当 `count` 为零时，`sids` 可以为空指针。
    pub(super) unsafe fn set_app_container_config(
        &self,
        count: u32,
        sids: *const SidAndAttributes,
    ) -> u32 {
        // SAFETY: 函数指针来自已加载的 `FirewallAPI.dll`，输入缓冲区有效性由调用方保证。
        unsafe { (self.set_app_container_config_fn)(count, sids) }
    }
}

impl Drop for FirewallApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            let module = self.module;
            self.module = ptr::null_mut();
            // SAFETY: `self.module` 已置空转移所有权，`Drop` 中仅释放一次。
            let _ = unsafe { free_library(module) };
        }
    }
}

pub(super) fn format_network_isolation_error(api_name: &str, code: u32) -> String {
    let win32_code = if code & 0xffff_0000 == 0x8007_0000 {
        Some(code & 0xffff)
    } else if code <= u16::MAX as u32 {
        Some(code)
    } else {
        None
    };
    let explanation = match code {
        ERROR_ACCESS_DENIED | HRESULT_ACCESS_DENIED => "权限不足",
        87 | 0x8007_0057 => "参数无效",
        0x8000_4005 => "系统拒绝了低层配置",
        _ => "未知错误",
    };
    let system_message = win32_code.map_or_else(
        || "无法解析系统错误文本".to_string(),
        |value| std::io::Error::from_raw_os_error(value as i32).to_string(),
    );
    format!("{api_name} 失败，错误码 0x{code:08X}（{explanation}：{system_message}）")
}

pub(super) fn is_access_denied(code: u32) -> bool {
    matches!(code, ERROR_ACCESS_DENIED | HRESULT_ACCESS_DENIED)
}

pub(super) fn free_app_containers_succeeded(code: u32) -> bool {
    // 部分 Windows 版本按 BOOL 实现该函数，释放成功返回 TRUE(1)，而不是 ERROR_SUCCESS(0)。
    matches!(code, ERROR_SUCCESS | FREE_APP_CONTAINERS_BOOL_SUCCESS)
}

/// # Safety
/// `value` 必须为空指针，或指向可读 UTF-16 存储；存储长度须至少到首个 NUL，或至少包含
/// `MAX_UTF16_LENGTH` 个可读单元。
pub(super) unsafe fn read_utf16(value: *const u16) -> Option<String> {
    if value.is_null() {
        return None;
    }
    // SAFETY: `value` 非空，调用方保证其可读至首个 NUL 或至少 `MAX_UTF16_LENGTH` 个 UTF-16 单元。
    let text = unsafe {
        let mut length = 0;
        while length < MAX_UTF16_LENGTH && *value.add(length) != 0 {
            length += 1;
        }
        if length == MAX_UTF16_LENGTH {
            return None;
        }
        String::from_utf16_lossy(slice::from_raw_parts(value, length))
    };
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn read_utf16_buffer(value: &[u16]) -> Option<String> {
    let length = value.iter().position(|item| *item == 0)?;
    let text = String::from_utf16_lossy(value.get(..length)?)
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

/// 按枚举会话复用的 Shlwapi.dll 本地化资源解析器。
pub(super) struct IndirectStringLoader {
    module: HMODULE,
    load_string: Option<LoadIndirectStringFn>,
}

impl IndirectStringLoader {
    pub(super) fn load() -> Self {
        let library_name = "Shlwapi.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `library_name` 为以 NUL 结尾的 UTF-16 字符串，返回的模块句柄在 `Drop` 中释放。
        let module = unsafe { LoadLibraryW(library_name.as_ptr()) };
        if module.is_null() {
            return Self {
                module,
                load_string: None,
            };
        }
        // SAFETY: `module` 已由 `LoadLibraryW` 成功加载，符号名使用 NUL 结尾的 C 字符串字面量。
        let load_string = unsafe {
            GetProcAddress(module, c"SHLoadIndirectString".as_ptr().cast())
        }
        // SAFETY: `GetProcAddress` 返回的非空指针签名与 Windows `SHLoadIndirectString` ABI 一致。
        .map(|address| unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, LoadIndirectStringFn>(
                address,
            )
        });
        Self {
            module,
            load_string,
        }
    }

    pub(super) fn resolve(&self, value: &str) -> Option<String> {
        let load_string = self.load_string?;
        if !value.starts_with("@{") {
            return None;
        }
        let source = value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut output = vec![0u16; 512];
        // SAFETY: `source` 为 NUL 结尾 UTF-16 输入，`output` 为 `len` 个可读写的 `u16` 缓冲区，末参可空。
        let result = unsafe {
            load_string(
                source.as_ptr(),
                output.as_mut_ptr(),
                output.len() as u32,
                ptr::null_mut(),
            )
        };
        (result >= 0).then(|| read_utf16_buffer(&output)).flatten()
    }
}

impl Drop for IndirectStringLoader {
    fn drop(&mut self) {
        if !self.module.is_null() {
            let module = self.module;
            self.module = ptr::null_mut();
            // SAFETY: `self.module` 已置空转移所有权，`Drop` 中仅释放一次。
            let _ = unsafe { free_library(module) };
        }
    }
}

/// # Safety
/// `value` 必须为空指针，或在本次调用期间指向可读的 SID 缓冲区。
pub(super) unsafe fn copy_sid(value: *mut c_void) -> io::Result<Vec<u8>> {
    if value.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "UWP SID 指针为空"));
    }
    // SAFETY: `value` 已确认非空，调用方保证其指向本次调用期间可读的 SID 缓冲区。
    if unsafe { IsValidSid(value) } == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "UWP SID 无效"));
    }
    // SAFETY: `IsValidSid` 已确认输入 SID 有效，可安全查询其字节长度。
    let length = unsafe { GetLengthSid(value) };
    // SAFETY: `IsValidSid` 与 `GetLengthSid` 已确认缓冲区包含 `length` 个可读字节，立即拷贝为拥有型 `Vec<u8>`。
    Ok(unsafe { slice::from_raw_parts(value as *const u8, length as usize).to_vec() })
}

/// # Safety
/// `sids` 必须为空指针，或为 `GetAppContainerConfig` 返回且尚未释放的数组；`count` 必须与
/// 返回的条目数一致，且每个非空 SID 均由进程堆分配。
pub(super) unsafe fn free_loopback_sid_config(
    count: u32,
    sids: *mut SidAndAttributes,
) -> io::Result<()> {
    if sids.is_null() {
        return Ok(());
    }
    // SAFETY: `GetProcessHeap` 为无参线程安全查询，返回当前进程堆句柄且调用方不得关闭。
    let heap = unsafe { GetProcessHeap() };
    if heap.is_null() {
        return Err(io::Error::other("获取进程堆失败"));
    }
    let mut errors = Vec::new();
    // SAFETY: 调用方保证 `sids` 非空且为 `GetAppContainerConfig` 返回的 `count` 个连续条目，释放前独占访问。
    let items = unsafe { slice::from_raw_parts_mut(sids, count as usize) };
    for item in items {
        // SAFETY: `item.sid` 非空且按 `GetAppContainerConfig` 契约由进程堆分配，仅在此处释放一次。
        if !item.sid.is_null() && unsafe { HeapFree(heap, 0, item.sid) } == 0 {
            errors.push(format!(
                "释放 UWP SID 失败：{}",
                io::Error::last_os_error()
            ));
        }
    }
    // SAFETY: 所有子 SID 已尝试释放，`sids` 外层数组由进程堆分配，仅在此处释放一次。
    if unsafe { HeapFree(heap, 0, sids as *mut c_void) } == 0 {
        errors.push(format!(
            "释放 UWP SID 数组失败：{}",
            io::Error::last_os_error()
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("；")))
    }
}

unsafe fn free_library(module: HMODULE) -> io::Result<()> {
    // SAFETY: 调用方保证 `module` 为有效的 `LoadLibraryW` 返回句柄且未被重复释放。
    if unsafe { FreeLibrary(module) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[path = "uwp_api_test.rs"]
mod tests;
