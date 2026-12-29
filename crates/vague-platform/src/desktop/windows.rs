use std::{io, mem::size_of, net::Ipv4Addr, ptr};

use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
    INTERNET_OPTION_REFRESH, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTION_LISTW,
    INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
    InternetQueryOptionW, InternetSetOptionW, PROXY_TYPE_PROXY,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};

// Windows 网络相关平台辅助。

pub(super) fn allow_foreground_activation() {
    // SAFETY: ASFW_ANY 是 Win32 AllowSetForegroundWindow 规定的合法常量，用于允许唤醒进程置前显示。
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
}

pub(super) fn proxy_bypass_string(bypass: &[String]) -> String {
    let mut values = Vec::new();
    for item in bypass {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        match sysproxy::utils::ipv4_cidr_to_wildcard(item) {
            Ok(wildcards) if wildcards.is_empty() => {
                let address = item.strip_suffix("/32").unwrap_or(item);
                if address.parse::<Ipv4Addr>().is_ok() {
                    values.push(address.to_string());
                }
            }
            Ok(wildcards) => values.extend(wildcards),
            Err(_) => values.push(item.to_string()),
        }
    }
    values.join(";")
}

pub(super) fn set_proxy_bypass(bypass: &[String]) -> io::Result<()> {
    let flags = query_proxy_flags()?;
    if flags & PROXY_TYPE_PROXY == 0 {
        return Ok(());
    }

    let mut bypass = proxy_bypass_string(bypass)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut option = INTERNET_PER_CONN_OPTIONW {
        dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
        Value: INTERNET_PER_CONN_OPTIONW_0 {
            pszValue: bypass.as_mut_ptr(),
        },
    };
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: ptr::null_mut(),
        dwOptionCount: 1,
        dwOptionError: 0,
        pOptions: &mut option,
    };
    // SAFETY: list、option 和 bypass 在调用期间存活，内部指针指向其有效 UTF-16 缓冲区；
    // WinINet 的 per-connection 设置选项允许首参数为空以表示当前用户的默认连接。
    let set_ok = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        ) != 0
    };
    if !set_ok {
        let os_error = io::Error::last_os_error();
        return Err(io::Error::new(
            os_error.kind(),
            format!("WinINet代理绕过设置失败：{os_error}"),
        ));
    }

    notify_proxy_change()
}

fn query_proxy_flags() -> io::Result<u32> {
    let mut option = INTERNET_PER_CONN_OPTIONW {
        dwOption: INTERNET_PER_CONN_FLAGS,
        Value: INTERNET_PER_CONN_OPTIONW_0::default(),
    };
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: ptr::null_mut(),
        dwOptionCount: 1,
        dwOptionError: 0,
        pOptions: &mut option,
    };
    let mut size = size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
    // SAFETY: list、option 和 size 都是可写的有效局部变量，pOptions 指向存活的 option；
    // WinINet 的 per-connection 查询选项允许首参数为空以查询当前用户的默认连接。
    let success = unsafe {
        InternetQueryOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            &mut size,
        )
    };
    if success == 0 {
        let os_error = io::Error::last_os_error();
        return Err(io::Error::new(
            os_error.kind(),
            format!("WinINet代理状态读取失败：{os_error}"),
        ));
    }
    if list.dwOptionError != 0 {
        return Err(io::Error::other(format!(
            "WinINet代理状态读取失败（选项索引：{}）",
            list.dwOptionError
        )));
    }
    // SAFETY: 查询成功且 dwOption 指定 INTERNET_PER_CONN_FLAGS，因此输出联合体当前字段为 dwValue。
    Ok(unsafe { option.Value.dwValue })
}

fn notify_proxy_change() -> io::Result<()> {
    // SAFETY: 此选项通知系统代理配置变化；WinINet 规定该通知不需要句柄或缓冲区。
    let changed_ok = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
            ptr::null(),
            0,
        ) != 0
    };
    if !changed_ok {
        let os_error = io::Error::last_os_error();
        return Err(io::Error::new(
            os_error.kind(),
            format!("WinINet代理设置变更通知失败：{os_error}"),
        ));
    }
    // SAFETY: 此刷新选项不需要句柄或缓冲区，调用参数符合 WinINet 接口约定。
    let refresh_ok =
        unsafe { InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0) != 0 };
    if !refresh_ok {
        let os_error = io::Error::last_os_error();
        return Err(io::Error::new(
            os_error.kind(),
            format!("WinINet代理设置刷新失败：{os_error}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "windows_test.rs"]
mod tests;
