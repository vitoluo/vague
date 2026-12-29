// Linux 与 macOS 共用的 POSIX TUN/网络接口工具。

use std::ffi::{CStr, CString};
use std::io;
use std::net::IpAddr;
use std::ptr;

use route_manager::Route;

pub(crate) struct IfAddrsGuard(pub(crate) *mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 非空且由 `getifaddrs` 分配，由本 `Drop` 实现唯一释放。
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

pub(crate) fn interface_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: `name` 为有效的 NUL 结尾 C 字符串。
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

pub(crate) fn interface_name(index: u32) -> io::Result<String> {
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: `name` 为容量 `IFNAMSIZ` 的可写缓冲区，满足 `if_indextoname` 要求。
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENXIO) || error.raw_os_error() == Some(libc::ENODEV) {
            return Err(io::Error::new(io::ErrorKind::NotFound, error));
        }
        return Err(error);
    }
    // SAFETY: `if_indextoname` 成功后保证在 `name` 缓冲区内写入 NUL 结尾字符串。
    Ok(unsafe { CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

pub(crate) fn route_interface_index(route: &Route, platform_label: &str) -> io::Result<u32> {
    let index = match route.if_index().filter(|index| *index != 0) {
        Some(index) => index,
        None => match route.if_name() {
            Some(name) => interface_index(name)?,
            None => {
                return Err(invalid_data(&format!(
                    "{platform_label} 路由候选缺少接口索引和名称"
                )));
            }
        },
    };
    let name = interface_name(index)?;

    let mut head = ptr::null_mut::<libc::ifaddrs>();
    // SAFETY: `head` 为栈上可写指针，`getifaddrs` 成功后由 `IfAddrsGuard` 唯一释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrsGuard(head);
    let mut is_up = false;
    let mut current = list.0;
    while !current.is_null() {
        // SAFETY: `current` 非空且指向 `list` 内有效的 `ifaddrs` 链表节点。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null()
            // SAFETY: `entry.ifa_name` 已判非空且由 `getifaddrs` 保证以 NUL 结尾。
            && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes()
        {
            is_up |= entry.ifa_flags & libc::IFF_UP as u32 != 0;
        }
        current = entry.ifa_next;
    }

    if !is_up {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("{platform_label} 路由接口 {index} 未启用"),
        ));
    }
    Ok(index)
}

pub(crate) fn prefix_length(mask: IpAddr) -> Option<u8> {
    match mask {
        IpAddr::V4(mask) => {
            let bits = u32::from(mask);
            let prefix = bits.leading_ones();
            let expected = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (bits == expected).then_some(prefix as u8)
        }
        IpAddr::V6(mask) => {
            let bits = u128::from(mask);
            let prefix = bits.leading_ones();
            let expected = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (bits == expected).then_some(prefix as u8)
        }
    }
}

pub(crate) fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
