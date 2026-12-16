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
use windows_sys::Win32::NetworkManagement::Ndis::{NET_IF_ADMIN_STATUS_UP, NET_LUID_LH};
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
    ensure_elevated()?;
    validate_intent(intent)?;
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
    // tun-rs 返回有效 NET_LUID 联合体；读取其数值成员用于身份快照。
    let luid_value = unsafe { luid.Value };
    let if_index = dev.if_index()?;
    let guid = luid_to_guid(&luid)?;
    Ok(Identity {
        guid,
        luid: luid_value,
        if_index,
    })
}

pub fn verify_identity(id: &Identity) -> io::Result<()> {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = id.luid;
    // row 已设置待验证的 LUID，Windows API 同步填充其余接口身份字段。
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != ERROR_SUCCESS {
        let os_error = io::Error::from_raw_os_error(status as i32);
        return Err(io::Error::new(
            os_error.kind(),
            format!("读取 Windows TUN 网络接口状态失败：{os_error}"),
        ));
    }
    let guid = luid_to_guid(&row.InterfaceLuid)?;
    if guid != id.guid || row.InterfaceIndex != id.if_index {
        return Err(invalid_data("Windows TUN GUID、LUID 或索引已变化"));
    }
    Ok(())
}

pub fn non_session_addresses(id: &Identity) -> io::Result<Vec<(IpAddr, u8)>> {
    let adapters = read_adapters()?;
    non_session_addresses_from_adapters(&adapters, id)
}

fn non_session_addresses_from_adapters(
    adapters: &[AdapterInfo],
    id: &Identity,
) -> io::Result<Vec<(IpAddr, u8)>> {
    let mut session_matches = adapters.iter().filter(|adapter| adapter.luid == id.luid);
    let session = session_matches
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Windows TUN 网络接口已消失"))?;
    if session_matches.next().is_some() {
        return Err(invalid_data("Windows LUID 对应多个网络适配器"));
    }
    if session.guid != id.guid || session.if_index != id.if_index {
        return Err(invalid_data("Windows TUN GUID、LUID 或索引已变化"));
    }

    let mut addresses = Vec::new();
    for adapter in adapters {
        if adapter.luid == id.luid {
            continue;
        }
        for &(address, prefix) in &adapter.addresses {
            let max_prefix = match address {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                return Err(invalid_data("Windows 网络接口地址前缀长度超出范围"));
            }
            addresses.push((address, prefix));
        }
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
    // row 仅包含来自 route 的候选标识，API 用当前接口状态填充并核验。
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != ERROR_SUCCESS {
        return Err(win32_error(status, "读取 Windows 路由接口状态失败"));
    }

    // GetIfEntry2 已成功返回并填充此联合体。
    let actual_luid = unsafe { row.InterfaceLuid.Value };
    if route_index.is_some_and(|index| row.InterfaceIndex != index)
        || route_luid.is_some_and(|luid| actual_luid != luid)
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Windows 路由接口 LUID 或索引已变化",
        ));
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
    // socket、索引和选项长度均已按 Windows API 的接口族约定准备好。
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
        // 紧接 SOCKET_ERROR 读取当前线程的 Winsock 错误码。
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

fn validate_intent(intent: &Intent) -> io::Result<()> {
    validate_name(&intent.name)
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
    // 首次调用仅查询所需缓冲区长度，传入空适配器缓冲区。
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
        // buffer 按查询长度分配并满足 u64 对齐，API 在其范围内写入适配器链表。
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
            // current 沿 API 返回的适配器链表移动，直至空指针。
            let adapter = unsafe { &*current };
            let luid_value = unsafe { adapter.Luid.Value };
            let guid = luid_to_guid(&adapter.Luid)?;
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let mut addresses = read_unicast_addresses(adapter.FirstUnicastAddress);
            addresses.sort_unstable();
            addresses.dedup();
            adapters.push(AdapterInfo {
                guid,
                luid: luid_value,
                if_index,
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
        // current 沿适配器的单播地址链表移动，直至空指针。
        let entry = unsafe { &*current };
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
    // Windows API 返回的地址可能未按 Rust sockaddr 对齐，先非对齐读取地址族。
    match unsafe { std::ptr::addr_of!((*address).sa_family).read_unaligned() } {
        AF_INET => {
            // 地址族已确认，完整结构体通过非对齐读取复制到局部变量。
            let address = unsafe { address.cast::<SOCKADDR_IN>().read_unaligned() };
            // 地址族已确认，联合体字段取自有效的 IPv4 sockaddr。
            let octets = unsafe { address.sin_addr.S_un.S_addr.to_ne_bytes() };
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6 => {
            // 地址族已确认，完整结构体通过非对齐读取复制到局部变量。
            let address = unsafe { address.cast::<SOCKADDR_IN6>().read_unaligned() };
            // 地址族已确认，联合体字段取自有效的 IPv6 sockaddr。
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
    // FriendlyName 指针由适配器枚举 API 提供，最多读取 4096 个 UTF-16 单元。
    while length < 4096 && unsafe { *value.add(length) } != 0 {
        length += 1;
    }
    // 已扫描到 NUL 或达到读取上限，构造长度受限的 UTF-16 切片。
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(value, length) })
}

fn luid_to_guid(luid: &NET_LUID_LH) -> io::Result<u128> {
    let mut guid = GUID::default();
    // luid 引用有效的 Windows 接口标识，guid 指向可写输出结构体。
    let result = unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) };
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
    io::Error::other(format!(
        "{message}：{}",
        io::Error::from_raw_os_error(code as i32)
    ))
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
