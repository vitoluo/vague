use super::sockaddr_to_ip;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn parses_misaligned_sockaddr_family_and_ipv4_data() {
    let mut value: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    value.sin_family = libc::AF_INET as libc::sa_family_t;
    value.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 7]);

    let mut storage = vec![0u8; std::mem::size_of::<libc::sockaddr_in>() + 1];
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<libc::sockaddr_in>() };
    // 使用非对齐写入构造 getifaddrs sockaddr 的同类内存布局。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
    );
}

#[test]
fn parses_misaligned_sockaddr_family_and_ipv6_data() {
    let mut value: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    value.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    value.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();

    let mut storage = vec![0u8; std::mem::size_of::<libc::sockaddr_in6>() + 1];
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<libc::sockaddr_in6>() };
    // 使用非对齐写入构造 getifaddrs sockaddr 的同类内存布局。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
}
