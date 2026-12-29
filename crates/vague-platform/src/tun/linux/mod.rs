use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::ptr;

use route_manager::Route;
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

use crate::unix_tun::{IfAddrsGuard, interface_index, interface_name, invalid_data, prefix_length};

const IFNAMSIZ: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub if_index: u32,
}

pub fn prepare(
    name: &str,
    _description: &str,
    _guid: Option<u128>,
    _wintun_dll_path: Option<&std::path::Path>,
) -> io::Result<Intent> {
    ensure_elevated()?;
    validate_name(name)?;
    Ok(Intent {
        name: name.to_owned(),
    })
}

pub fn create(intent: &Intent) -> Result<AsyncDevice, super::TunCreateError> {
    match create_device(intent) {
        Ok(device) => Ok(device),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && interface_index(&intent.name).is_ok() =>
        {
            Err(super::TunCreateError::NameConflict { error, guid: None })
        }
        Err(error) => Err(error.into()),
    }
}

fn create_device(intent: &Intent) -> io::Result<AsyncDevice> {
    DeviceBuilder::new()
        .name(intent.name.clone())
        .layer(Layer::L3)
        .offload(false)
        .multi_queue(false)
        .packet_information(false)
        .enable(false)
        .build_async()
}

pub fn identity(dev: &AsyncDevice) -> io::Result<Identity> {
    Ok(Identity {
        name: dev.name()?,
        if_index: dev.if_index()?,
    })
}

fn ensure_elevated() -> io::Result<()> {
    if crate::elevation::is_elevated() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "创建或恢复 Linux TUN 设备需要提升权限",
        ))
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name == "." || name == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux TUN 名称长度或格式无效",
        ));
    }
    if name.contains('/') || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux TUN 名称包含非法字符",
        ));
    }
    Ok(())
}

pub fn route_interface_index(route: &Route) -> io::Result<u32> {
    crate::unix_tun::route_interface_index(route, "Linux")
}

pub fn bind_socket_to_interface(
    socket: &socket2::Socket,
    index: u32,
    _is_ipv4: bool,
) -> io::Result<()> {
    // Linux 的 SO_BINDTODEVICE 接收接口名称，名称须来自当前接口索引。
    let name = CString::new(interface_name(index)?)?;
    // SAFETY: `socket` 为有效 fd，`name` 为 NUL 结尾有效 CString，传入长度含终止符。
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn all_interface_addresses() -> io::Result<Vec<(IpAddr, u8)>> {
    let mut addresses: Vec<(IpAddr, u8)> = read_all_interface_addresses()?
        .into_iter()
        .map(|(_, address, prefix)| (address, prefix))
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

pub fn non_session_addresses(id: &Identity) -> io::Result<Vec<(IpAddr, u8)>> {
    let addresses = read_all_interface_addresses()?
        .into_iter()
        .filter(|(name, _, _)| name != &id.name)
        .map(|(_, address, prefix)| (address, prefix))
        .collect();
    Ok(addresses)
}

fn read_all_interface_addresses() -> io::Result<Vec<(String, IpAddr, u8)>> {
    let mut head = ptr::null_mut::<libc::ifaddrs>();
    // SAFETY: `head` 为栈上可写指针，`getifaddrs` 成功后由 `IfAddrsGuard` 唯一释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrsGuard(head);
    let mut addresses = Vec::new();
    let mut current = list.0;
    while !current.is_null() {
        // SAFETY: `current` 非空且指向 `list` 内存活的 `ifaddrs` 节点。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null()
            // SAFETY: `entry.ifa_addr` 为 `getifaddrs` 返回的有效 sockaddr 指针（或空）。
            && let Some(address) = unsafe { sockaddr_to_ip(entry.ifa_addr) }
        {
            let max_prefix = if address.is_ipv4() { 32 } else { 128 };
            // SAFETY: `entry.ifa_netmask` 为 `getifaddrs` 返回的有效 sockaddr 指针（或空）。
            let prefix = match unsafe { sockaddr_to_ip(entry.ifa_netmask) } {
                Some(mask) => prefix_length(mask)
                    .ok_or_else(|| invalid_data("Linux 接口子网掩码不是连续位掩码"))?,
                None => max_prefix,
            };
            // SAFETY: `entry.ifa_name` 已判非空且由 `getifaddrs` 保证以 NUL 结尾。
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            addresses.push((name, address, prefix));
        }
        current = entry.ifa_next;
    }
    Ok(addresses)
}

unsafe fn sockaddr_to_ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: `address` 非空且由调用方保证指向有效 `sockaddr` 存储，采用非对齐读取兼容任意对齐。
    match unsafe { ptr::addr_of!((*address).sa_family).read_unaligned() as i32 } {
        libc::AF_INET => {
            // SAFETY: 地址族已确认为 `AF_INET`，以非对齐读取拷贝 `sockaddr_in`。
            let address = unsafe { address.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(IpAddr::V4(Ipv4Addr::from(
                address.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: 地址族已确认为 `AF_INET6`，以非对齐读取拷贝 `sockaddr_in6`。
            let address = unsafe { address.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
