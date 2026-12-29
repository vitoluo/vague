use super::sockaddr_to_ip;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn parses_misaligned_sockaddr_family_and_ipv4_data() {
    // SAFETY: `libc::sockaddr_in` 为纯 C POD 结构体，全零初始化有效。
    let mut value: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    value.sin_family = libc::AF_INET as libc::sa_family_t;
    value.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 7]);

    let mut storage = vec![0u8; std::mem::size_of::<libc::sockaddr_in>() + 1];
    // SAFETY: `storage` 长度为 `size_of::<libc::sockaddr_in>() + 1`，偏移 1 仍在缓冲边界内。
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<libc::sockaddr_in>() };
    // SAFETY: 使用非对齐写入构造 `getifaddrs` `sockaddr` 的同类内存布局。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        // SAFETY: `address` 指向 `storage` 中刚写入的有效 `sockaddr_in` 布局。
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
    );
}

#[test]
fn parses_misaligned_sockaddr_family_and_ipv6_data() {
    // SAFETY: `libc::sockaddr_in6` 为纯 C POD 结构体，全零初始化有效。
    let mut value: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    value.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    value.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();

    let mut storage = vec![0u8; std::mem::size_of::<libc::sockaddr_in6>() + 1];
    // SAFETY: `storage` 长度为 `size_of::<libc::sockaddr_in6>() + 1`，偏移 1 仍在缓冲边界内。
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<libc::sockaddr_in6>() };
    // SAFETY: 使用非对齐写入构造 `getifaddrs` `sockaddr` 的同类内存布局。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        // SAFETY: `address` 指向 `storage` 中刚写入的有效 `sockaddr_in6` 布局。
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
}
