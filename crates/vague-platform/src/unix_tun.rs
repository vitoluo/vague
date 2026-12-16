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
            // 该链表由 getifaddrs 分配，并由此 guard 唯一释放。
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

pub(crate) fn interface_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name)?;
    // name 是有效的 NUL 结尾 C 字符串。
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

pub(crate) fn interface_name(index: u32) -> io::Result<String> {
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // name 是足够大的可写 IFNAMSIZ 缓冲区，index 来自调用方或系统路由。
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENXIO) || error.raw_os_error() == Some(libc::ENODEV) {
            return Err(io::Error::new(io::ErrorKind::NotFound, error));
        }
        return Err(error);
    }
    // if_indextoname 成功后写入的缓冲区以 NUL 结尾。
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
    // getifaddrs 初始化 head；后续由 IfAddrsGuard 释放返回链表。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrsGuard(head);
    let mut found = false;
    let mut is_up = false;
    let mut current = list.0;
    while !current.is_null() {
        // current 沿 getifaddrs 链表移动，直至空指针。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null()
            // ifa_name 由 getifaddrs 提供并保证以 NUL 结尾。
            && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes()
        {
            found = true;
            is_up |= entry.ifa_flags & libc::IFF_UP as u32 != 0;
        }
        current = entry.ifa_next;
    }

    if !found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{platform_label} 路由接口 {index} 不存在"),
        ));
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
