use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::ptr;

use route_manager::Route;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

use crate::unix_tun::{IfAddrsGuard, interface_name, invalid_data, prefix_length};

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
    ensure_elevated()?;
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

pub fn verify_identity(id: &Identity) -> io::Result<()> {
    let actual_name = interface_name(id.if_index)?;
    if actual_name != id.name {
        return Err(invalid_data("macOS utun 名称或接口索引与设备身份不匹配"));
    }
    Ok(())
}

pub fn non_session_addresses(identity: &Identity) -> io::Result<Vec<(IpAddr, u8)>> {
    let mut head = ptr::null_mut::<libc::ifaddrs>();
    // getifaddrs 初始化 head；后续由 IfAddrsGuard 释放返回链表。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let head = IfAddrsGuard(head);
    let mut addresses = Vec::new();
    let mut current = head.0;
    while !current.is_null() {
        // current 沿 getifaddrs 链表移动，直至空指针。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null() {
            // ifa_name 由 getifaddrs 提供并保证以 NUL 结尾。
            let name = unsafe { CStr::from_ptr(entry.ifa_name) };
            if name.to_bytes() == identity.name.as_bytes() {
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

        if let Some(address) = unsafe { sockaddr_to_ip(entry.ifa_addr) }
            && let Some(mask) = unsafe { sockaddr_to_ip(entry.ifa_netmask) }
        {
            if address.is_ipv4() != mask.is_ipv4() {
                return Err(invalid_data("macOS 接口地址与子网掩码地址族不匹配"));
            }
            let prefix = prefix_length(mask)
                .ok_or_else(|| invalid_data("macOS 接口子网掩码不是连续位掩码"))?;
            addresses.push((address, prefix));
        }
        current = entry.ifa_next;
    }

    drop(head);
    verify_identity(identity)?;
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
    // socket 与接口索引均由调用方提供，选项长度精确等于 u32。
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
    // 指针来自 getifaddrs 且非空；读取 sa_len 和 sa_family 用于校验结构布局。
    let length = usize::from(unsafe { (*address).sa_len });
    if length < 2 {
        return None;
    }
    match unsafe { (*address).sa_family as i32 } {
        libc::AF_INET => {
            let required =
                std::mem::offset_of!(libc::sockaddr_in, sin_addr) + size_of::<libc::in_addr>();
            if length < required {
                return None;
            }
            // `sockaddr_in` 的字段均允许全零表示，可安全初始化后再复制校验过的地址数据。
            let mut parsed: libc::sockaddr_in = unsafe { zeroed() };
            // 复制长度已限制为源地址声明长度和目标结构体大小的较小值。
            unsafe {
                ptr::copy_nonoverlapping(
                    address.cast::<u8>(),
                    (&mut parsed as *mut libc::sockaddr_in).cast::<u8>(),
                    length.min(size_of::<libc::sockaddr_in>()),
                )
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
            // `sockaddr_in6` 的字段均允许全零表示，可安全初始化后再复制校验过的地址数据。
            let mut parsed: libc::sockaddr_in6 = unsafe { zeroed() };
            // 复制长度已限制为源地址声明长度和目标结构体大小的较小值。
            unsafe {
                ptr::copy_nonoverlapping(
                    address.cast::<u8>(),
                    (&mut parsed as *mut libc::sockaddr_in6).cast::<u8>(),
                    length.min(size_of::<libc::sockaddr_in6>()),
                )
            };
            Some(IpAddr::V6(Ipv6Addr::from(parsed.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
