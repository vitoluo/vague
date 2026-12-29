use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::ptr;

use route_manager::Route;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

use crate::unix_tun::{IfAddrsGuard, invalid_data, prefix_length};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub if_index: u32,
}

pub fn prepare(
    _name: &str,
    _description: &str,
    _guid: Option<u128>,
    _wintun_dll_path: Option<&std::path::Path>,
) -> io::Result<Intent> {
    ensure_elevated()?;
    Ok(Intent)
}

pub fn create(_intent: &Intent) -> Result<AsyncDevice, super::TunCreateError> {
    DeviceBuilder::new()
        .layer(Layer::L3)
        .packet_information(false)
        .associate_route(false)
        .enable(false)
        .build_async()
        .map_err(Into::into)
}

pub fn identity(dev: &AsyncDevice) -> io::Result<Identity> {
    Ok(Identity {
        name: dev.name()?,
        if_index: dev.if_index()?,
    })
}

pub fn all_interface_addresses() -> io::Result<Vec<(IpAddr, u8)>> {
    read_interface_addresses(None)
}

pub fn non_session_addresses(identity: &Identity) -> io::Result<Vec<(IpAddr, u8)>> {
    read_interface_addresses(Some(identity))
}

fn read_interface_addresses(exclude: Option<&Identity>) -> io::Result<Vec<(IpAddr, u8)>> {
    let mut head = ptr::null_mut::<libc::ifaddrs>();
    // SAFETY: `head` 为栈上可写指针，`getifaddrs` 成功后由 `IfAddrsGuard` 唯一释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let head = IfAddrsGuard(head);
    let mut addresses = Vec::new();
    let mut current = head.0;
    while !current.is_null() {
        // SAFETY: `current` 非空且指向 `head` 内有效的 `ifaddrs` 节点。
        let entry = unsafe { &*current };
        if let Some(identity) = exclude
            && !entry.ifa_name.is_null()
        {
            // SAFETY: `entry.ifa_name` 已判非空且由 `getifaddrs` 保证以 NUL 结尾。
            let name = unsafe { CStr::from_ptr(entry.ifa_name) };
            if name.to_bytes() == identity.name.as_bytes() {
                // SAFETY: `entry.ifa_name` 为有效的 NUL 结尾接口名 C 字符串。
                let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
                if index == 0 {
                    return Err(io::Error::last_os_error());
                }
                if index != identity.if_index {
                    return Err(invalid_data(
                        "macOS utun 名称对应的接口索引在地址枚举期间发生变化",
                    ));
                }
                current = entry.ifa_next;
                continue;
            }
        }

        // SAFETY: `entry.ifa_addr` 与 `entry.ifa_netmask` 为 `getifaddrs` 返回的有效 sockaddr 指针（或空）。
        if let Some(address) = unsafe { sockaddr_to_ip(entry.ifa_addr) }
            // SAFETY: 同上，`entry.ifa_netmask` 为 `getifaddrs` 返回的有效 sockaddr 指针（或空）。
            && let Some(mask) = unsafe { sockaddr_to_ip(entry.ifa_netmask) }
        {
            let prefix = prefix_length(mask)
                .ok_or_else(|| invalid_data("macOS 接口子网掩码不是连续位掩码"))?;
            addresses.push((address, prefix));
        }
        current = entry.ifa_next;
    }

    drop(head);
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

fn ensure_elevated() -> io::Result<()> {
    if crate::elevation::is_elevated() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "创建或恢复 macOS TUN 设备需要提升权限",
        ))
    }
}

pub fn route_interface_index(route: &Route) -> io::Result<u32> {
    crate::unix_tun::route_interface_index(route, "macOS")
}

pub fn bind_socket_to_interface(
    socket: &socket2::Socket,
    index: u32,
    is_ipv4: bool,
) -> io::Result<()> {
    // macOS 的双栈出接口选项接收主机字节序的接口索引。
    let (level, option) = if is_ipv4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    // SAFETY: `socket` 为有效 fd，`&index` 指向 4 字节可读 `u32` 且与 `size_of::<u32>()` 匹配。
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&index as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe fn sockaddr_to_ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: `address` 非空且由调用方保证指向有效 `sockaddr` 存储，先读 `sa_len` 校验长度。
    let length = usize::from(unsafe { (*address).sa_len });
    if length < 2 {
        return None;
    }
    // SAFETY: 已校验 `length >= 2`，`sa_family` 位于结构体前 2 字节内。
    match unsafe { (*address).sa_family as i32 } {
        libc::AF_INET => {
            let required =
                std::mem::offset_of!(libc::sockaddr_in, sin_addr) + size_of::<libc::in_addr>();
            if length < required {
                return None;
            }
            // SAFETY: `libc::sockaddr_in` 为纯 C POD 结构体，全零初始化有效。
            let mut parsed: libc::sockaddr_in = unsafe { zeroed() };
            // SAFETY: 复制长度已钳制在 `length` 与 `size_of::<libc::sockaddr_in>()` 的较小值。
            unsafe {
                ptr::copy_nonoverlapping(
                    address.cast::<u8>(),
                    (&mut parsed as *mut libc::sockaddr_in).cast::<u8>(),
                    length.min(size_of::<libc::sockaddr_in>()),
                );
            };
            Some(IpAddr::V4(Ipv4Addr::from(
                parsed.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            let required =
                std::mem::offset_of!(libc::sockaddr_in6, sin6_addr) + size_of::<libc::in6_addr>();
            if length < required {
                return None;
            }
            // SAFETY: `libc::sockaddr_in6` 为纯 C POD 结构体，全零初始化有效。
            let mut parsed: libc::sockaddr_in6 = unsafe { zeroed() };
            // SAFETY: 复制长度已钳制在 `length` 与 `size_of::<libc::sockaddr_in6>()` 的较小值。
            unsafe {
                ptr::copy_nonoverlapping(
                    address.cast::<u8>(),
                    (&mut parsed as *mut libc::sockaddr_in6).cast::<u8>(),
                    length.min(size_of::<libc::sockaddr_in6>()),
                );
            };
            Some(IpAddr::V6(Ipv6Addr::from(parsed.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
