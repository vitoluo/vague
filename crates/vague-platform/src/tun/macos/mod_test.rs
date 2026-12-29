use super::sockaddr_to_ip;
use crate::unix_tun::prefix_length;
use std::mem::{offset_of, size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn parses_contiguous_ipv4_and_ipv6_prefixes() {
    assert_eq!(
        prefix_length(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
        Some(24)
    );
    assert_eq!(
        prefix_length(IpAddr::V6(Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0, 0, 0, 0, 0
        ))),
        Some(48)
    );
    assert_eq!(prefix_length(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), Some(0));
}

#[test]
fn rejects_non_contiguous_ipv4_and_ipv6_masks() {
    assert_eq!(
        prefix_length(IpAddr::V4(Ipv4Addr::new(255, 0, 255, 0))),
        None
    );
    assert_eq!(
        prefix_length(IpAddr::V6(Ipv6Addr::new(
            0xffff, 0xff00, 0xffff, 0, 0, 0, 0, 0
        ))),
        None
    );
}

#[test]
fn parses_truncated_sockaddrs_after_zero_filling_missing_tail() {
    // SAFETY: `libc::sockaddr_in` 为纯 C POD 结构体，全零初始化有效。
    let mut ipv4: libc::sockaddr_in = unsafe { zeroed() };
    ipv4.sin_len = (offset_of!(libc::sockaddr_in, sin_addr) + size_of::<libc::in_addr>()) as u8;
    ipv4.sin_family = libc::AF_INET as _;
    ipv4.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 10]);
    assert!(usize::from(ipv4.sin_len) < size_of::<libc::sockaddr_in>());
    assert_eq!(
        // SAFETY: `ipv4` 为当前栈帧有效的 `sockaddr_in` 结构体，`sin_len` 在其尺寸内。
        unsafe { sockaddr_to_ip((&ipv4 as *const libc::sockaddr_in).cast()) },
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
    );

    // SAFETY: `libc::sockaddr_in6` 为纯 C POD 结构体，全零初始化有效。
    let mut ipv6: libc::sockaddr_in6 = unsafe { zeroed() };
    ipv6.sin6_len = (offset_of!(libc::sockaddr_in6, sin6_addr) + size_of::<libc::in6_addr>()) as u8;
    ipv6.sin6_family = libc::AF_INET6 as _;
    ipv6.sin6_addr.s6_addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10).octets();
    assert!(usize::from(ipv6.sin6_len) < size_of::<libc::sockaddr_in6>());
    assert_eq!(
        // SAFETY: `ipv6` 为当前栈帧有效的 `sockaddr_in6` 结构体，`sin6_len` 在其尺寸内。
        unsafe { sockaddr_to_ip((&ipv6 as *const libc::sockaddr_in6).cast()) },
        Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10
        ))),
    );
}

#[test]
fn ignores_unspecified_sockaddr_family() {
    // SAFETY: `libc::sockaddr` 为纯 C POD 结构体，全零初始化有效。
    let mut address: libc::sockaddr = unsafe { zeroed() };
    address.sa_len = 2;
    address.sa_family = libc::AF_UNSPEC as _;
    assert_eq!(
        // SAFETY: `address` 为当前栈帧有效的 `sockaddr` 结构体，`sa_len` 为 2。
        unsafe { sockaddr_to_ip(&address) },
        None
    );
}
