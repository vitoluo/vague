use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::ptr::{null, null_mut};

use route_manager::Route;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfEntry2,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, NET_IF_ADMIN_STATUS_UP, NET_LUID_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
    SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ERROR, WSAGetLastError, setsockopt,
};
use windows_sys::core::GUID;

const WINTUN_RING_CAPACITY: u32 = 8 * 1024 * 1024;
const MAX_ADAPTER_NAME_UNITS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    name: String,
    description: String,
    guid: u128,
    wintun_dll_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub guid: u128,
    pub luid: u64,
    pub if_index: u32,
}

struct AdapterInfo {
    guid: u128,
    luid: u64,
    if_index: u32,
    oper_up: bool,
    name: String,
    addresses: Vec<(IpAddr, u8)>,
}

pub fn prepare(
    name: &str,
    description: &str,
    guid: Option<u128>,
    wintun_dll_path: Option<&Path>,
) -> io::Result<Intent> {
    ensure_elevated()?;
    validate_name(name)?;
    let guid = guid.ok_or_else(|| invalid_data("Windows TUN GUID 参数缺失"))?;
    let wintun_dll_path = wintun_dll_path
        .filter(|path| path.is_absolute())
        .ok_or_else(|| invalid_data("Wintun DLL 路径缺失或不是绝对路径"))?
        .to_str()
        .ok_or_else(|| invalid_data("Wintun DLL 路径无法转换为 Windows 字符串"))?
        .to_owned();
    Ok(Intent {
        name: name.to_owned(),
        description: description.to_owned(),
        guid,
        wintun_dll_path,
    })
}

pub fn create(intent: &Intent) -> Result<AsyncDevice, super::TunCreateError> {
    match create_wintun_device(intent) {
        Ok(device) => Ok(device),
        Err(create_error) if create_error.kind() == io::ErrorKind::AlreadyExists => {
            match find_named_adapter(&intent.name) {
                Ok(Some(adapter)) => Err(super::TunCreateError::NameConflict {
                    error: create_error,
                    guid: Some(adapter.guid),
                }),
                Ok(None) => Err(create_error.into()),
                Err(adapter_error) => Err(io::Error::other(format!(
                    "创建 TUN 设备失败（{create_error}）；检查同名接口失败（{adapter_error}）"
                ))
                .into()),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn create_wintun_device(intent: &Intent) -> io::Result<AsyncDevice> {
    DeviceBuilder::new()
        .name(intent.name.clone())
        .device_guid(intent.guid)
        .description(&intent.description)
        .wintun_file(intent.wintun_dll_path.clone())
        .ring_capacity(WINTUN_RING_CAPACITY)
        .delete_driver(false)
        .inherit_enable_state()
        .build_async()
}

pub fn identity(dev: &AsyncDevice) -> io::Result<Identity> {
    let luid = dev.if_luid()?;
    // SAFETY: `tun-rs` 返回有效 `NET_LUID_LH` 联合体，读取其 `Value` 成员以快照 64 位数值。
    let luid_value = unsafe { luid.Value };
    let if_index = dev.if_index()?;
    let guid = luid_to_guid(luid)?;
    Ok(Identity {
        guid,
        luid: luid_value,
        if_index,
    })
}

pub fn all_interface_addresses() -> io::Result<Vec<(IpAddr, u8)>> {
    let adapters = read_adapters()?;
    let mut addresses = Vec::new();
    for adapter in adapters {
        if !adapter.oper_up {
            continue;
        }
        collect_validated_addresses(&adapter.addresses, &mut addresses)?;
    }
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

pub fn non_session_addresses(id: &Identity) -> io::Result<Vec<(IpAddr, u8)>> {
    let adapters = read_adapters()?;
    non_session_addresses_from_adapters(&adapters, id)
}

fn collect_validated_addresses(
    source: &[(IpAddr, u8)],
    target: &mut Vec<(IpAddr, u8)>,
) -> io::Result<()> {
    for &(address, prefix) in source {
        let max_prefix = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(invalid_data("Windows 网络接口地址前缀长度超出范围"));
        }
        target.push((address, prefix));
    }
    Ok(())
}

fn non_session_addresses_from_adapters(
    adapters: &[AdapterInfo],
    id: &Identity,
) -> io::Result<Vec<(IpAddr, u8)>> {
    let session = adapters
        .iter()
        .find(|adapter| adapter.luid == id.luid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Windows TUN 网络接口已消失"))?;
    if session.guid != id.guid || session.if_index != id.if_index {
        return Err(invalid_data("Windows TUN GUID、LUID 或索引已变化"));
    }

    let mut addresses = Vec::new();
    for adapter in adapters {
        if adapter.luid == id.luid {
            continue;
        }
        collect_validated_addresses(&adapter.addresses, &mut addresses)?;
    }
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

pub fn route_interface_index(route: &Route) -> io::Result<u32> {
    let route_index = route.if_index().filter(|index| *index != 0);
    let route_luid = route.luid().filter(|luid| *luid != 0);
    if route_index.is_none() && route_luid.is_none() {
        return Err(invalid_data("Windows 路由候选缺少接口 LUID 和索引"));
    }

    let mut row = MIB_IF_ROW2::default();
    if let Some(index) = route_index {
        row.InterfaceIndex = index;
    }
    if let Some(luid) = route_luid {
        row.InterfaceLuid.Value = luid;
    }
    // SAFETY: `row` 仅含来自 `route` 的候选标识，指向栈上独占可写结构体。
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status, "读取 Windows 路由接口状态失败"));
    }

    if row.AdminStatus != NET_IF_ADMIN_STATUS_UP {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("Windows 路由接口 {} 未启用", row.InterfaceIndex),
        ));
    }
    Ok(row.InterfaceIndex)
}

pub fn bind_socket_to_interface(
    socket: &socket2::Socket,
    index: u32,
    is_ipv4: bool,
) -> io::Result<()> {
    let (level, option, value) = interface_binding_option(index, is_ipv4);
    // SAFETY: `socket` 为存活有效套接字，`&value` 指向 4 字节可读 `u32` 且与 `size_of::<u32>()` 匹配。
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&value as *const u32).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: 紧随 `SOCKET_ERROR` 读取当前线程的 Winsock 错误码。
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

fn interface_binding_option(index: u32, is_ipv4: bool) -> (i32, i32, u32) {
    // Windows 的 IPv4 选项要求网络字节序；IPv6 选项要求主机字节序。
    if is_ipv4 {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    }
}

fn ensure_elevated() -> io::Result<()> {
    if crate::elevation::is_elevated() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows TUN 设备操作需要提升权限",
        ))
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    let units = name.encode_utf16().count();
    if name.trim().is_empty()
        || name.contains('\0')
        || units >= MAX_ADAPTER_NAME_UNITS
        || name.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows TUN 名称为空或超出 Wintun 名称范围",
        ));
    }
    Ok(())
}

fn find_named_adapter(name: &str) -> io::Result<Option<AdapterInfo>> {
    let mut matches = read_adapters()?
        .into_iter()
        .filter(|adapter| adapter.name.eq_ignore_ascii_case(name));
    let adapter = matches.next();
    if matches.next().is_some() {
        return Err(invalid_data("Windows FriendlyName 对应多个网络适配器"));
    }
    Ok(adapter)
}

fn read_adapters() -> io::Result<Vec<AdapterInfo>> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut required = 0u32;
    // SAFETY: 首次调用传入空缓冲区与可写 `required` 长度，仅用于查询所需字节数。
    let first =
        unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, null(), null_mut(), &mut required) };
    if first == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first != ERROR_BUFFER_OVERFLOW && first != ERROR_SUCCESS {
        return Err(win32_error(first, "枚举 Windows 网络适配器失败"));
    }
    if first == ERROR_SUCCESS && required == 0 {
        return Ok(Vec::new());
    }

    for _ in 0..3 {
        let words = (required as usize).div_ceil(size_of::<u64>());
        let mut buffer = vec![0u64; words];
        let buffer_bytes = words
            .checked_mul(size_of::<u64>())
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| invalid_data("Windows 网络适配器数据长度超出范围"))?;
        let mut available = buffer_bytes;
        // SAFETY: `buffer` 按 `u64` 对齐且字节容量等于 `available`，API 仅在该缓冲区内写入适配器链表。
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut available,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            required = available;
            continue;
        }
        if result == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if result != ERROR_SUCCESS {
            return Err(win32_error(result, "读取 Windows 网络适配器失败"));
        }

        let mut adapters = Vec::new();
        let mut current = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !current.is_null() {
            // SAFETY: `current` 非空且指向 API 填充进 `buffer` 的有效适配器链表节点。
            let adapter = unsafe { &*current };
            // SAFETY: `adapter.Luid` 由 API 完整写入，读取其 64 位数值视图。
            let luid_value = unsafe { adapter.Luid.Value };
            let guid = luid_to_guid(adapter.Luid)?;
            // SAFETY: `adapter.Anonymous1.Anonymous.IfIndex` 为 API 写入的接口索引联合体字段。
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let addresses = read_unicast_addresses(adapter.FirstUnicastAddress);
            adapters.push(AdapterInfo {
                guid,
                luid: luid_value,
                if_index,
                oper_up: adapter.OperStatus == IfOperStatusUp,
                // SAFETY: `adapter.FriendlyName` 指向 `buffer` 内由 API 写入的 NUL 终止 UTF-16 字符串（或空）。
                name: unsafe { wide_ptr_to_string(adapter.FriendlyName) },
                addresses,
            });
            current = adapter.Next;
        }
        return Ok(adapters);
    }

    Err(io::Error::other(
        "Windows 网络适配器列表持续变化，无法完成读回",
    ))
}

fn read_unicast_addresses(mut current: *mut IP_ADAPTER_UNICAST_ADDRESS_LH) -> Vec<(IpAddr, u8)> {
    let mut addresses = Vec::new();
    while !current.is_null() {
        // SAFETY: `current` 非空且指向 `buffer` 内有效的单播地址链表节点。
        let entry = unsafe { &*current };
        // SAFETY: `entry.Address.lpSockaddr` 为 API 写入的有效 sockaddr 指针（或空）。
        if let Some(address) = unsafe { sockaddr_to_ip(entry.Address.lpSockaddr) } {
            addresses.push((address, entry.OnLinkPrefixLength));
        }
        current = entry.Next;
    }
    addresses
}

unsafe fn sockaddr_to_ip(address: *const SOCKADDR) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: `address` 非空且调用方保证其指向有效 `SOCKADDR` 存储，使用非对齐读取兼容任意对齐。
    match unsafe { std::ptr::addr_of!((*address).sa_family).read_unaligned() } {
        AF_INET => {
            // SAFETY: 地址族已确认为 `AF_INET`，以非对齐读取拷贝 `SOCKADDR_IN`。
            let address = unsafe { address.cast::<SOCKADDR_IN>().read_unaligned() };
            // SAFETY: 已按 `AF_INET` 解包，联合体 `S_un.S_addr` 字段有效。
            let octets = unsafe { address.sin_addr.S_un.S_addr.to_ne_bytes() };
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6 => {
            // SAFETY: 地址族已确认为 `AF_INET6`，以非对齐读取拷贝 `SOCKADDR_IN6`。
            let address = unsafe { address.cast::<SOCKADDR_IN6>().read_unaligned() };
            // SAFETY: 已按 `AF_INET6` 解包，联合体 `u.Byte` 覆盖完整 16 字节 IPv6 地址。
            Some(IpAddr::V6(Ipv6Addr::from(unsafe {
                address.sin6_addr.u.Byte
            })))
        }
        _ => None,
    }
}

unsafe fn wide_ptr_to_string(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: `value` 非空且由调用方保证在遇到 NUL 或 4096 单元前可读。
    while length < 4096 && unsafe { *value.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: 已确认 `value` 起连续 `length` 个 `u16` 单元可读。
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(value, length) })
}

fn luid_to_guid(luid: NET_LUID_LH) -> io::Result<u128> {
    let mut guid = GUID::default();
    // SAFETY: `luid` 为有效栈上接口标识，`guid` 为独占可写输出结构体。
    let result = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if result != ERROR_SUCCESS {
        return Err(win32_error(result, "Windows LUID 转 GUID 失败"));
    }
    Ok(guid_to_u128(guid))
}

fn guid_to_u128(guid: GUID) -> u128 {
    ((guid.data1 as u128) << 96)
        | ((guid.data2 as u128) << 80)
        | ((guid.data3 as u128) << 64)
        | u64::from_be_bytes(guid.data4) as u128
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn win32_error(code: u32, message: &str) -> io::Error {
    let os_error = io::Error::from_raw_os_error(code as i32);
    io::Error::new(os_error.kind(), format!("{message}：{os_error}"))
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
