use super::*;

fn test_adapter(guid: u128, luid: u64, if_index: u32, addresses: Vec<(IpAddr, u8)>) -> AdapterInfo {
    AdapterInfo {
        guid,
        luid,
        if_index,
        oper_up: true,
        name: String::new(),
        addresses,
    }
}

#[test]
fn non_session_address_enumeration_excludes_only_the_session_interface() {
    let id = Identity {
        guid: 1,
        luid: 3,
        if_index: 4,
    };
    let adapters = vec![
        test_adapter(
            id.guid,
            id.luid,
            id.if_index,
            vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)],
        ),
        test_adapter(
            5,
            6,
            7,
            vec![
                (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
                (
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    64,
                ),
            ],
        ),
    ];

    let addresses = non_session_addresses_from_adapters(&adapters, &id).unwrap();

    assert_eq!(
        addresses,
        vec![
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                64,
            ),
        ]
    );
}

#[test]
fn non_session_address_enumeration_rejects_changed_or_missing_identity() {
    let id = Identity {
        guid: 1,
        luid: 3,
        if_index: 4,
    };
    let changed = vec![test_adapter(5, id.luid, id.if_index, Vec::new())];
    assert_eq!(
        non_session_addresses_from_adapters(&changed, &id)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        non_session_addresses_from_adapters(&[], &id)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn non_session_address_enumeration_rejects_invalid_prefix_lengths() {
    let id = Identity {
        guid: 1,
        luid: 3,
        if_index: 4,
    };
    let adapters = vec![
        test_adapter(id.guid, id.luid, id.if_index, Vec::new()),
        test_adapter(5, 6, 7, vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)]),
    ];

    assert_eq!(
        non_session_addresses_from_adapters(&adapters, &id)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn interface_binding_options_use_each_family_byte_order() {
    let index = 0x0102_0304;

    assert_eq!(
        interface_binding_option(index, true),
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    );
    assert_eq!(
        interface_binding_option(index, false),
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    );
}

#[test]
fn parses_misaligned_sockaddr_family_and_ipv4_data() {
    // SAFETY: `SOCKADDR_IN` 为纯 C POD 结构体，全零初始化有效。
    let mut value: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    value.sin_family = AF_INET;
    value.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 7]);

    let mut storage = vec![0u8; size_of::<SOCKADDR_IN>() + 1];
    // SAFETY: `storage` 长度为 `size_of::<SOCKADDR_IN>() + 1`，偏移 1 仍在缓冲边界内。
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<SOCKADDR_IN>() };
    // SAFETY: 使用非对齐写入构造 Windows API `sockaddr` 的同类内存布局，长度已在分配内。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        // SAFETY: `address` 指向 `storage` 中刚写入的有效 `SOCKADDR_IN` 布局。
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
    );
}

#[test]
fn parses_misaligned_sockaddr_family_and_ipv6_data() {
    // SAFETY: `SOCKADDR_IN6` 为纯 C POD 结构体，全零初始化有效。
    let mut value: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
    value.sin6_family = AF_INET6;
    // Windows sockaddr 字段保存 IPv6 地址字节。
    value.sin6_addr.u.Byte = Ipv6Addr::LOCALHOST.octets();

    let mut storage = vec![0u8; size_of::<SOCKADDR_IN6>() + 1];
    // SAFETY: `storage` 长度为 `size_of::<SOCKADDR_IN6>() + 1`，偏移 1 仍在缓冲边界内。
    let address = unsafe { storage.as_mut_ptr().add(1).cast::<SOCKADDR_IN6>() };
    // SAFETY: 使用非对齐写入构造 Windows API `sockaddr` 的同类内存布局，长度已在分配内。
    unsafe { address.write_unaligned(value) };

    assert_eq!(
        // SAFETY: `address` 指向 `storage` 中刚写入的有效 `SOCKADDR_IN6` 布局。
        unsafe { sockaddr_to_ip(address.cast()) },
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
}
