use super::*;

#[cfg(windows)]
use std::path::Path;

#[test]
fn bridge_rejects_an_already_stopped_session() {
    let (_sender, shutdown) = watch::channel(true);
    assert_eq!(
        ensure_bridge_active(&shutdown).unwrap_err().kind(),
        io::ErrorKind::Interrupted,
    );
}

#[test]
fn tun_config_validates_mtu_bounds() {
    for invalid_mtu in [1279, u16::MAX as u32 + 1] {
        assert_eq!(
            TunConfig {
                device: "tun-test",
                mtu: invalid_mtu,
                fake_ip_pools: FakeIpPools::default(),
                ipv6_stack_available: true,
            }
            .validate()
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for valid_mtu in [1280_u16, u16::MAX] {
        assert_eq!(
            TunConfig {
                device: "tun-test",
                mtu: u32::from(valid_mtu),
                fake_ip_pools: FakeIpPools::default(),
                ipv6_stack_available: true,
            }
            .validate()
            .unwrap()
            .mtu,
            valid_mtu
        );
    }
}

#[cfg(windows)]
#[test]
fn device_guid_is_a_stable_utf8_md5_value() {
    assert_eq!(device_guid("test"), 0x098f6bcd4621d373cade4e832627b4f6);
    assert_ne!(device_guid("test"), device_guid("Test"));
}

#[cfg(windows)]
#[test]
fn wintun_path_is_an_absolute_sibling_of_the_executable() {
    let executable = Path::new(r"C:\解包目录\vague.exe");

    let path = resolve_wintun_dll_path(executable).unwrap();

    assert_eq!(path, Path::new(r"C:\解包目录\wintun.dll"));
    assert!(path.is_absolute());
}

#[test]
fn extracts_client_udp_endpoint_from_icmpv4_and_icmpv6_port_unreachable() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        Icmpv4Repr, Icmpv6Repr, IpAddress, Ipv4Address, Ipv4Repr, Ipv6Address, Ipv6Repr, UdpRepr,
    };

    // 1. IPv4 ICMP Type 3 Code 3（携带截断至 IP 头 + 8 字节 UDP 头的内层报文）
    let inner_v4_src = Ipv4Address::new(1, 1, 1, 1);
    let inner_v4_dst = Ipv4Address::new(198, 18, 0, 1);
    let inner_udp_payload = [0xaa; 32];
    let mut inner_v4_buf = vec![0u8; 20 + 8 + inner_udp_payload.len()];
    let inner_v4_repr = Ipv4Repr {
        src_addr: inner_v4_src,
        dst_addr: inner_v4_dst,
        next_header: IpProtocol::Udp,
        payload_len: 8 + inner_udp_payload.len(),
        hop_limit: 64,
    };
    inner_v4_repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut inner_v4_buf),
        &ChecksumCapabilities::default(),
    );
    UdpRepr {
        src_port: 443,
        dst_port: 54321,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut inner_v4_buf[20..]),
        &IpAddress::Ipv4(inner_v4_src),
        &IpAddress::Ipv4(inner_v4_dst),
        inner_udp_payload.len(),
        |buf| buf.copy_from_slice(&inner_udp_payload),
        &ChecksumCapabilities::default(),
    );
    let quoted_v4 = &inner_v4_buf[..28];
    let icmp4_repr = Icmpv4Repr::DstUnreachable {
        reason: Icmpv4DstUnreachable::PortUnreachable,
        header: inner_v4_repr,
        data: &quoted_v4[20..],
    };
    let mut outer_v4_buf = vec![0u8; 20 + icmp4_repr.buffer_len()];
    let outer_v4_repr = Ipv4Repr {
        src_addr: inner_v4_dst,
        dst_addr: inner_v4_src,
        next_header: IpProtocol::Icmp,
        payload_len: icmp4_repr.buffer_len(),
        hop_limit: 64,
    };
    outer_v4_repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut outer_v4_buf),
        &ChecksumCapabilities::default(),
    );
    icmp4_repr.emit(
        &mut Icmpv4Packet::new_unchecked(&mut outer_v4_buf[20..]),
        &ChecksumCapabilities::default(),
    );
    assert_eq!(
        extract_icmp_port_unreachable_udp_client(&outer_v4_buf),
        Some("198.18.0.1:54321".parse().unwrap())
    );

    // 2. 非 Port Unreachable（如 NetUnreachable）必须忽略。
    let mut non_port_v4 = outer_v4_buf.clone();
    non_port_v4[21] = u8::from(Icmpv4DstUnreachable::NetUnreachable);
    // 重算 ICMP 校验和
    Icmpv4Packet::new_unchecked(&mut non_port_v4[20..]).fill_checksum();
    assert_eq!(extract_icmp_port_unreachable_udp_client(&non_port_v4), None);

    // 3. IPv6 ICMPv6 Type 1 Code 4
    let inner_v6_src = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let inner_v6_dst = Ipv6Address::new(0x2001, 2, 0, 0, 0, 0, 0, 1);
    let mut inner_v6_buf = vec![0u8; 40 + 8 + 16];
    let inner_v6_repr = Ipv6Repr {
        src_addr: inner_v6_src,
        dst_addr: inner_v6_dst,
        next_header: IpProtocol::Udp,
        payload_len: 8 + 16,
        hop_limit: 64,
    };
    inner_v6_repr.emit(&mut Ipv6Packet::new_unchecked(&mut inner_v6_buf));
    UdpRepr {
        src_port: 443,
        dst_port: 54322,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut inner_v6_buf[40..]),
        &IpAddress::Ipv6(inner_v6_src),
        &IpAddress::Ipv6(inner_v6_dst),
        16,
        |buf| buf.fill(0xbb),
        &ChecksumCapabilities::default(),
    );
    let quoted_v6 = &inner_v6_buf[..48];
    let icmp6_repr = Icmpv6Repr::DstUnreachable {
        reason: Icmpv6DstUnreachable::PortUnreachable,
        header: inner_v6_repr,
        data: &quoted_v6[40..],
    };
    let mut outer_v6_buf = vec![0u8; 40 + icmp6_repr.buffer_len()];
    let outer_v6_repr = Ipv6Repr {
        src_addr: inner_v6_dst,
        dst_addr: inner_v6_src,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp6_repr.buffer_len(),
        hop_limit: 64,
    };
    outer_v6_repr.emit(&mut Ipv6Packet::new_unchecked(&mut outer_v6_buf));
    icmp6_repr.emit(
        &inner_v6_dst,
        &inner_v6_src,
        &mut Icmpv6Packet::new_unchecked(&mut outer_v6_buf[40..]),
        &ChecksumCapabilities::default(),
    );
    assert_eq!(
        extract_icmp_port_unreachable_udp_client(&outer_v6_buf),
        Some("[2001:2::1]:54322".parse().unwrap())
    );
}

#[tokio::test]
async fn netstack_replies_rst_for_non_syn_ipv4_and_ipv6_tcp_packets() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpAddress, Ipv4Address, Ipv4Repr, Ipv6Address, Ipv6Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };

    let parts = build_netstack(1500).unwrap();
    let runner_task = tokio::spawn(parts.runner);
    let (mut sink, mut stream) = parts.stack.split();

    // 1. 发送未建连的非 SYN（仅 ACK）IPv4 TCP 包，验证 netstack_smoltcp 回复 RST。
    let v4_src = Ipv4Address::new(198, 18, 0, 1);
    let v4_dst = Ipv4Address::new(93, 184, 216, 34);
    let tcp_v4 = TcpRepr {
        src_port: 51001,
        dst_port: 443,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(1000),
        ack_number: Some(TcpSeqNumber(2000)),
        window_len: 1024,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: b"stale",
    };
    let mut pkt_v4 = vec![0u8; 20 + tcp_v4.buffer_len()];
    Ipv4Repr {
        src_addr: v4_src,
        dst_addr: v4_dst,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_v4.buffer_len(),
        hop_limit: 64,
    }
    .emit(
        &mut Ipv4Packet::new_unchecked(&mut pkt_v4),
        &ChecksumCapabilities::default(),
    );
    tcp_v4.emit(
        &mut TcpPacket::new_unchecked(&mut pkt_v4[20..]),
        &IpAddress::Ipv4(v4_src),
        &IpAddress::Ipv4(v4_dst),
        &ChecksumCapabilities::default(),
    );
    sink.send(pkt_v4).await.unwrap();

    let reply_v4 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("等待 IPv4 RST 响应超时")
        .unwrap()
        .unwrap();
    let ip4 = Ipv4Packet::new_checked(&reply_v4).unwrap();
    assert_eq!(ip4.src_addr(), v4_dst);
    assert_eq!(ip4.dst_addr(), v4_src);
    assert_eq!(ip4.next_header(), IpProtocol::Tcp);
    let rst4 = TcpPacket::new_checked(ip4.payload()).unwrap();
    assert!(rst4.rst());
    assert_eq!(rst4.src_port(), 443);
    assert_eq!(rst4.dst_port(), 51001);

    // 2. 发送未建连的非 SYN（仅 ACK）IPv6 TCP 包，验证 netstack_smoltcp 回复 RST。
    let v6_src = Ipv6Address::new(0x2001, 2, 0, 0, 0, 0, 0, 1);
    let v6_dst = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);
    let tcp_v6 = TcpRepr {
        src_port: 51002,
        dst_port: 443,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(3000),
        ack_number: Some(TcpSeqNumber(4000)),
        window_len: 1024,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: b"stale6",
    };
    let mut pkt_v6 = vec![0u8; 40 + tcp_v6.buffer_len()];
    Ipv6Repr {
        src_addr: v6_src,
        dst_addr: v6_dst,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_v6.buffer_len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv6Packet::new_unchecked(&mut pkt_v6));
    tcp_v6.emit(
        &mut TcpPacket::new_unchecked(&mut pkt_v6[40..]),
        &IpAddress::Ipv6(v6_src),
        &IpAddress::Ipv6(v6_dst),
        &ChecksumCapabilities::default(),
    );
    sink.send(pkt_v6).await.unwrap();

    let reply_v6 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("等待 IPv6 RST 响应超时")
        .unwrap()
        .unwrap();
    let ip6 = Ipv6Packet::new_checked(&reply_v6).unwrap();
    assert_eq!(ip6.src_addr(), v6_dst);
    assert_eq!(ip6.dst_addr(), v6_src);
    assert_eq!(ip6.next_header(), IpProtocol::Tcp);
    let rst6 = TcpPacket::new_checked(ip6.payload()).unwrap();
    assert!(rst6.rst());
    assert_eq!(rst6.src_port(), 443);
    assert_eq!(rst6.dst_port(), 51002);

    drop(sink);
    drop(stream);
    runner_task.abort();
}

#[test]
fn builds_valid_ipv4_and_ipv6_icmp_port_unreachable_packets_with_roundtrip() {
    use smoltcp::wire::{Ipv4Address, Ipv6Address};

    // 1. IPv4 长载荷（> 64B）先计算真实校验和再截断，确保无双写内层 IP 头且反向解析闭环。
    let client_v4: SocketAddr = "198.18.0.1:54321".parse().unwrap();
    let server_v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let long_payload: Vec<u8> = (0..256_u16).map(|v| (v & 0xff) as u8).collect();
    let pkt_v4 = build_icmp_port_unreachable(client_v4, server_v4, &long_payload).unwrap();
    assert_eq!(pkt_v4.len(), 20 + 8 + 20 + 8 + 64);
    assert!(pkt_v4.len() <= 576);

    let outer_v4 = Ipv4Packet::new_checked(&pkt_v4).unwrap();
    assert!(outer_v4.verify_checksum());
    assert_eq!(outer_v4.src_addr(), Ipv4Address::new(93, 184, 216, 34));
    assert_eq!(outer_v4.dst_addr(), Ipv4Address::new(198, 18, 0, 1));
    assert_eq!(outer_v4.next_header(), IpProtocol::Icmp);

    let icmp4 = Icmpv4Packet::new_checked(outer_v4.payload()).unwrap();
    assert!(icmp4.verify_checksum());
    assert_eq!(icmp4.msg_type(), Icmpv4Message::DstUnreachable);
    assert_eq!(
        icmp4.msg_code(),
        u8::from(Icmpv4DstUnreachable::PortUnreachable)
    );
    assert_eq!(&outer_v4.payload()[4..8], &[0, 0, 0, 0]);

    let quoted_v4 = icmp4.data();
    assert_eq!(quoted_v4.len(), 20 + 8 + 64);
    let inner_v4 = Ipv4Packet::new_unchecked(quoted_v4);
    assert_eq!(inner_v4.version(), 4);
    assert_eq!(inner_v4.header_len(), 20);
    assert!(inner_v4.verify_checksum());
    assert_eq!(inner_v4.total_len(), (20 + 8 + long_payload.len()) as u16);
    assert_eq!(inner_v4.src_addr(), Ipv4Address::new(198, 18, 0, 1));
    assert_eq!(inner_v4.dst_addr(), Ipv4Address::new(93, 184, 216, 34));
    assert_eq!(inner_v4.next_header(), IpProtocol::Udp);
    // 确认内层 IP 头未双写：偏移 20 处直接是 UDP 头（src=54321, dst=443, len=264）。
    let inner_udp4 = UdpPacket::new_unchecked(&quoted_v4[20..28]);
    assert_eq!(inner_udp4.src_port(), 54321);
    assert_eq!(inner_udp4.dst_port(), 443);
    assert_eq!(inner_udp4.len(), (8 + long_payload.len()) as u16);
    assert_eq!(&quoted_v4[28..], &long_payload[..64]);
    assert_eq!(
        extract_icmp_port_unreachable_udp_client(&pkt_v4),
        Some(server_v4)
    );

    // 2. IPv4-mapped IPv6 地址规范化为合法 IPv4 报文。
    let mapped_client: SocketAddr = "[::ffff:198.18.0.1]:50001".parse().unwrap();
    let mapped_server: SocketAddr = "[::ffff:1.1.1.1]:443".parse().unwrap();
    let mapped_pkt = build_icmp_port_unreachable(mapped_client, mapped_server, b"quic").unwrap();
    assert_eq!(
        extract_icmp_port_unreachable_udp_client(&mapped_pkt),
        Some("1.1.1.1:443".parse().unwrap())
    );

    // 3. IPv6 报文验证长度、外层 ICMPv6 伪首部校验和及内层无双写。
    let client_v6: SocketAddr = "[2001:2::1]:54322".parse().unwrap();
    let server_v6: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
    let pkt_v6 = build_icmp_port_unreachable(client_v6, server_v6, &long_payload).unwrap();
    assert_eq!(pkt_v6.len(), 40 + 8 + 40 + 8 + 64);
    assert!(pkt_v6.len() <= 1280);

    let outer_v6 = Ipv6Packet::new_checked(&pkt_v6).unwrap();
    let outer_src6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let outer_dst6 = Ipv6Address::new(0x2001, 2, 0, 0, 0, 0, 0, 1);
    assert_eq!(outer_v6.src_addr(), outer_src6);
    assert_eq!(outer_v6.dst_addr(), outer_dst6);
    assert_eq!(outer_v6.next_header(), IpProtocol::Icmpv6);

    let icmp6 = Icmpv6Packet::new_checked(outer_v6.payload()).unwrap();
    assert!(icmp6.verify_checksum(&outer_src6, &outer_dst6));
    assert_eq!(icmp6.msg_type(), Icmpv6Message::DstUnreachable);
    assert_eq!(
        icmp6.msg_code(),
        u8::from(Icmpv6DstUnreachable::PortUnreachable)
    );
    assert_eq!(&outer_v6.payload()[4..8], &[0, 0, 0, 0]);

    let quoted_v6 = icmp6.payload();
    assert_eq!(quoted_v6.len(), 40 + 8 + 64);
    let inner_v6 = Ipv6Packet::new_unchecked(quoted_v6);
    assert_eq!(inner_v6.version(), 6);
    assert_eq!(inner_v6.payload_len(), (8 + long_payload.len()) as u16);
    assert_eq!(inner_v6.next_header(), IpProtocol::Udp);
    let inner_udp6 = UdpPacket::new_unchecked(&quoted_v6[40..48]);
    assert_eq!(inner_udp6.src_port(), 54322);
    assert_eq!(inner_udp6.dst_port(), 443);
    assert_eq!(inner_udp6.len(), (8 + long_payload.len()) as u16);
    assert_ne!(inner_udp6.checksum(), 0);
    assert_eq!(&quoted_v6[48..], &long_payload[..64]);
    assert_eq!(
        extract_icmp_port_unreachable_udp_client(&pkt_v6),
        Some(server_v6)
    );

    // 4. 构造使 IPv6 UDP 反码和为 0xFFFF（补码为 0x0000）的 2 字节载荷，确认按 RFC 8200 写为 0xFFFF。
    let probe = build_icmp_port_unreachable(client_v6, server_v6, &[0, 0]).unwrap();
    let probe_udp_csum = UdpPacket::new_unchecked(&probe[40 + 8 + 40..40 + 8 + 48]).checksum();
    // 令 payload_word = probe_udp_csum（取 1's complement 加法抵消原校验和得到 0xFFFF -> 写 0xFFFF）。
    let compensating_payload = probe_udp_csum.to_be_bytes();
    let zero_sum_pkt =
        build_icmp_port_unreachable(client_v6, server_v6, &compensating_payload).unwrap();
    let zero_sum_udp = UdpPacket::new_unchecked(&zero_sum_pkt[40 + 8 + 40..40 + 8 + 48]);
    assert_eq!(zero_sum_udp.checksum(), 0xFFFF);

    // 5. 非法输入全部返回 None：端口 0、组播、广播、未指定、地址族不匹配、超限载荷。
    assert!(
        build_icmp_port_unreachable("198.18.0.1:0".parse().unwrap(), server_v4, b"a").is_none()
    );
    assert!(
        build_icmp_port_unreachable(client_v4, "93.184.216.34:0".parse().unwrap(), b"a").is_none()
    );
    assert!(
        build_icmp_port_unreachable(client_v4, "224.0.0.251:5353".parse().unwrap(), b"a").is_none()
    );
    assert!(
        build_icmp_port_unreachable(client_v4, "255.255.255.255:443".parse().unwrap(), b"a")
            .is_none()
    );
    assert!(
        build_icmp_port_unreachable("0.0.0.0:1234".parse().unwrap(), server_v4, b"a").is_none()
    );
    assert!(
        build_icmp_port_unreachable(client_v6, "[ff02::1]:443".parse().unwrap(), b"a").is_none()
    );
    assert!(build_icmp_port_unreachable("[::]:1234".parse().unwrap(), server_v6, b"a").is_none());
    assert!(build_icmp_port_unreachable(client_v4, server_v6, b"a").is_none());
    let oversized = vec![0_u8; usize::from(u16::MAX)];
    assert!(build_icmp_port_unreachable(client_v4, server_v4, &oversized).is_none());
    assert!(build_icmp_port_unreachable(client_v6, server_v6, &oversized).is_none());
}

#[tokio::test]
async fn to_device_loop_survives_icmp_inject_close_and_single_packet_write_error() {
    use std::sync::{Arc, Mutex};

    let (stack_tx, stack_rx) = mpsc::channel::<io::Result<Vec<u8>>>(8);
    let stack_stream = futures_util::stream::unfold(stack_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let (icmp_tx, icmp_rx) = mpsc::channel::<Vec<u8>>(8);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    struct StubSender {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl TunPacketSender for StubSender {
        fn send_packet<'a>(
            &'a self,
            packet: &'a [u8],
            _shutdown: &'a mut watch::Receiver<bool>,
        ) -> futures_util::future::BoxFuture<'a, io::Result<()>> {
            let packet = packet.to_vec();
            let sent = Arc::clone(&self.sent);
            Box::pin(async move {
                // 模拟单包注入写失败（含非停机 Interrupted 与 InvalidInput）
                if packet == b"bad-inject" {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "模拟单包写错"));
                }
                if packet == b"eintr-inject" {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "模拟瞬态中断"));
                }
                sent.lock().unwrap().push(packet);
                Ok(())
            })
        }
    }

    let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sender = StubSender {
        sent: Arc::clone(&sent),
    };
    let loop_task = tokio::spawn(async move {
        run_to_device_loop(Box::pin(stack_stream), Some(icmp_rx), shutdown_rx, &sender).await
    });

    // 1. 注入失败包不中断主转发循环
    icmp_tx.send(b"bad-inject".to_vec()).await.unwrap();
    icmp_tx.send(b"eintr-inject".to_vec()).await.unwrap();
    icmp_tx.send(b"good-inject".to_vec()).await.unwrap();
    stack_tx.send(Ok(b"stack-1".to_vec())).await.unwrap();

    // 2. 关闭 icmp_inject 通道后主转发仍持续工作
    drop(icmp_tx);
    tokio::task::yield_now().await;
    stack_tx.send(Ok(b"stack-2".to_vec())).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if sent.lock().unwrap().len() >= 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("等待主转发与正常注入包写入超时");

    let recorded = sent.lock().unwrap().clone();
    assert!(recorded.contains(&b"good-inject".to_vec()));
    assert!(recorded.contains(&b"stack-1".to_vec()));
    assert!(recorded.contains(&b"stack-2".to_vec()));

    // 3. 停机信号正常结束循环
    shutdown_tx.send_replace(true);
    let err = loop_task.await.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
}
