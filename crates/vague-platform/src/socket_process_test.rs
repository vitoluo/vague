use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;

use super::*;

#[test]
fn matches_exact_ipv4_and_ipv6_endpoints() {
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let v6: IpAddr = "2001:db8::10".parse().unwrap();
    let endpoints = LocalUdpEndpoints::from_endpoints([(v4, 5353), (v6, 443)]);

    assert!(endpoints.contains(v4, 5353));
    assert!(endpoints.contains(v6, 443));
    assert!(!endpoints.contains(v4, 5354));
    assert!(!endpoints.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)), 5353));
}

#[test]
fn matches_ipv4_wildcard_and_dual_stack_wildcard() {
    let v4_any = LocalUdpEndpoints::from_endpoints([(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 12345)]);
    assert!(v4_any.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 12345));
    assert!(!v4_any.contains(IpAddr::V6("2001:db8::1".parse().unwrap()), 12345));

    let dual_any = LocalUdpEndpoints::from_endpoints([(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 54321)]);
    assert!(dual_any.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 54321));
    assert!(dual_any.contains(IpAddr::V6("2001:db8::1".parse().unwrap()), 54321));
    assert!(!dual_any.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 54322));
}

#[test]
fn canonicalizes_ipv4_mapped_ipv6_endpoints() {
    let mapped: IpAddr = "::ffff:192.0.2.5".parse().unwrap();
    let endpoints = LocalUdpEndpoints::from_endpoints([(mapped, 7777)]);

    assert!(endpoints.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)), 7777));
    assert!(endpoints.contains(mapped, 7777));
}

#[test]
fn parses_macos_pcblist_n_records() {
    let mut buffer = Vec::new();
    // 24 字节 xinpgen 头部
    buffer.extend_from_slice(&24u32.to_ne_bytes());
    buffer.extend_from_slice(&[0u8; 20]);

    // 104 字节 xinpcb_n（IPv4 127.0.0.1:45678）
    let mut rec_v4 = vec![0u8; 104];
    rec_v4[0..4].copy_from_slice(&104u32.to_ne_bytes());
    rec_v4[4..8].copy_from_slice(&0x10u32.to_ne_bytes());
    rec_v4[18..20].copy_from_slice(&45678u16.to_be_bytes());
    rec_v4[44] = 0x1;
    rec_v4[76..80].copy_from_slice(&[127, 0, 0, 1]);
    buffer.extend_from_slice(&rec_v4);

    // 76 字节 xsocket_n + 4 字节对齐填充（测试 (rec_len + 7) & !7）
    let mut rec_sock = vec![0u8; 80];
    rec_sock[0..4].copy_from_slice(&76u32.to_ne_bytes());
    rec_sock[4..8].copy_from_slice(&0x1u32.to_ne_bytes());
    buffer.extend_from_slice(&rec_sock);

    // 104 字节 xinpcb_n（IPv6 [::]:45679，双栈 vflag=0x3）
    let mut rec_v6 = vec![0u8; 104];
    rec_v6[0..4].copy_from_slice(&104u32.to_ne_bytes());
    rec_v6[4..8].copy_from_slice(&0x10u32.to_ne_bytes());
    rec_v6[18..20].copy_from_slice(&45679u16.to_be_bytes());
    rec_v6[44] = 0x3;
    buffer.extend_from_slice(&rec_v6);

    // 24 字节 xinpgen 尾部
    buffer.extend_from_slice(&24u32.to_ne_bytes());
    buffer.extend_from_slice(&[0u8; 20]);

    let endpoints = macos::parse_macos_udp_pcblist_n(&buffer).expect("解析 pcblist_n 失败");
    assert!(endpoints.contains(IpAddr::V4(Ipv4Addr::LOCALHOST), 45678));
    assert!(endpoints.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 45679));
    assert!(endpoints.contains(IpAddr::V6(Ipv6Addr::LOCALHOST), 45679));
}

#[test]
fn lists_live_bound_udp_socket() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("绑定本地测试 UDP socket 失败");
    let local_addr = socket.local_addr().expect("获取测试 UDP 地址失败");
    let endpoints = list_local_udp_endpoints().expect("枚举本地 UDP 端点失败");

    assert!(endpoints.contains(local_addr.ip(), local_addr.port()));
}

#[test]
fn batch_matcher_enforces_priority_canonicalization_and_fallback_flags() {
    let tcp_v4 = SocketQuery::tcp(
        "[::ffff:127.0.0.1]:41000".parse().unwrap(),
        "[::ffff:198.51.100.8]:443".parse().unwrap(),
    );
    let udp_exact_target = SocketQuery::udp("192.0.2.10:5300".parse().unwrap());
    let udp_v4_wildcard_target = SocketQuery::udp("192.0.2.11:5301".parse().unwrap());
    let udp_v6_wildcard_target = SocketQuery::udp("192.0.2.12:5302".parse().unwrap());
    let udp_v6_target = SocketQuery::udp("[2001:db8::10]:5303".parse().unwrap());

    let mut matcher = BatchMatcher::<u32>::new(&[
        tcp_v4,
        udp_exact_target,
        udp_v4_wildcard_target,
        udp_v6_wildcard_target,
        udp_v6_target,
    ]);

    assert!(matcher.has_ipv4_tcp());
    assert!(!matcher.has_ipv6_tcp());
    assert!(matcher.has_ipv4_udp());
    assert!(matcher.has_ipv6_udp());
    assert!(matcher.has_unmatched_ipv4_tcp());
    assert!(matcher.has_unmatched_ipv4_udp_for_v6_fallback());
    assert_eq!(matcher.ipv4_tcp_tuples().len(), 1);
    assert!(matcher.ipv6_tcp_tuples().is_empty());

    // 先写入 [::] 与 0.0.0.0 通配，确认 UDP 通配不触发 all_exact_matched。
    matcher.record_udp("[::]:5300".parse().unwrap(), 10);
    matcher.record_udp("0.0.0.0:5300".parse().unwrap(), 11);
    matcher.record_udp("192.0.2.10:5300".parse().unwrap(), 12);
    // 低优先级通配绝不可覆盖已有的高优先级命中。
    matcher.record_udp("0.0.0.0:5300".parse().unwrap(), 13);
    matcher.record_udp("[::]:5300".parse().unwrap(), 14);

    // 5301 先命中 [::] 后被 0.0.0.0 升级，再出现 [::] 不可降级。
    matcher.record_udp("[::]:5301".parse().unwrap(), 20);
    matcher.record_udp("0.0.0.0:5301".parse().unwrap(), 21);
    matcher.record_udp("[::]:5301".parse().unwrap(), 22);

    // 5302 仍未命中，应继续要求 IPv6 回退。
    assert!(matcher.has_unmatched_ipv4_udp_for_v6_fallback());
    matcher.record_udp("[::]:5302".parse().unwrap(), 30);
    assert!(!matcher.has_unmatched_ipv4_udp_for_v6_fallback());
    assert!(!matcher.all_exact_matched());

    // TCP 仅匹配四元组（映射地址归一化后相等），反向不匹配。
    matcher.record_tcp(
        "198.51.100.8:443".parse().unwrap(),
        "127.0.0.1:41000".parse().unwrap(),
        99,
    );
    assert!(matcher.has_unmatched_ipv4_tcp());
    matcher.record_tcp(
        "127.0.0.1:41000".parse().unwrap(),
        "198.51.100.8:443".parse().unwrap(),
        100,
    );
    assert!(!matcher.has_unmatched_ipv4_tcp());
    assert!(!matcher.all_exact_matched());

    assert_eq!(
        matcher.finish(),
        vec![Some(100), Some(12), Some(21), Some(30), None]
    );

    // 全部精确命中时 all_exact_matched 返回 true。
    let mut exact_only = BatchMatcher::<u32>::new(&[tcp_v4, udp_exact_target]);
    exact_only.record_tcp(
        "127.0.0.1:41000".parse().unwrap(),
        "198.51.100.8:443".parse().unwrap(),
        1,
    );
    exact_only.record_udp("192.0.2.10:5300".parse().unwrap(), 2);
    assert!(exact_only.all_exact_matched());
}

#[test]
fn parses_linux_netlink_frames_and_proc_helpers() {
    use linux::{
        InetDiagMsg, InetDiagSockId, NlMsgErr, NlMsgHdr, clean_linux_comm, clean_linux_exe_path,
        parse_netlink_frames, parse_socket_inode,
    };
    use std::mem::size_of;

    fn append_aligned_frame(buf: &mut Vec<u8>, hdr: NlMsgHdr, payload: &[u8]) {
        let total = size_of::<NlMsgHdr>() + payload.len();
        let mut aligned_hdr = hdr;
        aligned_hdr.nlmsg_len = total as u32;
        // SAFETY: `NlMsgHdr` 为 `#[repr(C)]` 纯 POD 结构体，`aligned_hdr` 在当前栈帧存活。
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts((&raw const aligned_hdr).cast::<u8>(), size_of::<NlMsgHdr>())
        };
        buf.extend_from_slice(hdr_bytes);
        buf.extend_from_slice(payload);
        let pad = ((total + 3) & !3) - total;
        buf.extend(std::iter::repeat_n(0u8, pad));
    }

    fn as_bytes<T>(val: &T) -> &[u8] {
        // SAFETY: 仅由本测试传入 `#[repr(C)]` 纯字节布局且无未初始化填充的结构体引用。
        unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
    }

    let mut msg_v4 = InetDiagMsg {
        idiag_family: 2,
        idiag_uid: 1000,
        idiag_inode: 4242,
        id: InetDiagSockId {
            idiag_sport: 45678u16.to_be_bytes(),
            idiag_dport: 443u16.to_be_bytes(),
            ..Default::default()
        },
        ..Default::default()
    };
    msg_v4.id.idiag_src[..4].copy_from_slice(&[127, 0, 0, 1]);
    msg_v4.id.idiag_dst[..4].copy_from_slice(&[93, 184, 216, 34]);

    let mut msg_v6 = InetDiagMsg {
        idiag_family: 10,
        idiag_uid: 1001,
        idiag_inode: 5353,
        id: InetDiagSockId {
            idiag_sport: 5353u16.to_be_bytes(),
            idiag_dport: 0u16.to_be_bytes(),
            idiag_src: Ipv6Addr::LOCALHOST.octets(),
            idiag_dst: Ipv6Addr::UNSPECIFIED.octets(),
            ..Default::default()
        },
        ..Default::default()
    };

    let mut buf = Vec::new();
    // 1. 串包 seq 必须忽略
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 20,
            nlmsg_seq: 99,
            ..Default::default()
        },
        as_bytes(&msg_v4),
    );
    // 2. NOOP + ACK(err=0) + IPv4 + IPv6 + DONE
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 1,
            nlmsg_seq: 7,
            ..Default::default()
        },
        &[1, 2, 3], // 非 4 字节对齐负载，测试 NLMSG_ALIGN
    );
    let ack = NlMsgErr {
        error: 0,
        ..Default::default()
    };
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 2,
            nlmsg_seq: 7,
            ..Default::default()
        },
        as_bytes(&ack),
    );
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 20,
            nlmsg_seq: 7,
            ..Default::default()
        },
        as_bytes(&msg_v4),
    );
    msg_v6.idiag_inode = 5353;
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 20,
            nlmsg_seq: 7,
            ..Default::default()
        },
        as_bytes(&msg_v6),
    );
    append_aligned_frame(
        &mut buf,
        NlMsgHdr {
            nlmsg_type: 3,
            nlmsg_seq: 7,
            ..Default::default()
        },
        &[],
    );

    let batch = parse_netlink_frames(&buf, 7).expect("解析 Netlink 多帧失败");
    assert!(batch.done);
    assert!(batch.ack);
    assert!(!batch.enoent);
    assert_eq!(batch.entries.len(), 2);
    assert_eq!(batch.entries[0].local, "127.0.0.1:45678".parse().unwrap());
    assert_eq!(
        batch.entries[0].remote,
        "93.184.216.34:443".parse().unwrap()
    );
    assert_eq!(batch.entries[0].uid, 1000);
    assert_eq!(batch.entries[0].inode, 4242);
    assert_eq!(batch.entries[1].local, "[::1]:5353".parse().unwrap());
    assert_eq!(batch.entries[1].inode, 5353);

    // ENOENT 帧
    let mut enoent_buf = Vec::new();
    let enoent_err = NlMsgErr {
        error: -2,
        ..Default::default()
    };
    append_aligned_frame(
        &mut enoent_buf,
        NlMsgHdr {
            nlmsg_type: 2,
            nlmsg_seq: 8,
            ..Default::default()
        },
        as_bytes(&enoent_err),
    );
    let enoent_batch = parse_netlink_frames(&enoent_buf, 8).expect("解析 ENOENT 帧失败");
    assert!(enoent_batch.enoent);
    assert!(enoent_batch.done);

    // 非 ENOENT 错误帧应返回 Err
    let mut err_buf = Vec::new();
    let eperm_err = NlMsgErr {
        error: -1,
        ..Default::default()
    };
    append_aligned_frame(
        &mut err_buf,
        NlMsgHdr {
            nlmsg_type: 2,
            nlmsg_seq: 9,
            ..Default::default()
        },
        as_bytes(&eperm_err),
    );
    assert!(parse_netlink_frames(&err_buf, 9).is_err());

    // /proc 解析辅助
    assert_eq!(parse_socket_inode("socket:[12345]"), Some(12345));
    assert_eq!(parse_socket_inode("socket:[0]"), None);
    assert_eq!(parse_socket_inode("pipe:[12345]"), None);
    assert_eq!(parse_socket_inode("socket:[abc]"), None);

    assert_eq!(
        clean_linux_exe_path("/usr/bin/my-app (deleted)"),
        Some(("my-app".to_owned(), "/usr/bin/my-app".to_owned()))
    );
    assert_eq!(
        clean_linux_exe_path("/opt/my (deleted) app/bin"),
        Some(("bin".to_owned(), "/opt/my (deleted) app/bin".to_owned()))
    );
    assert_eq!(clean_linux_comm("curl\n"), Some("curl".to_owned()));
    assert_eq!(clean_linux_comm("  \n"), None);
    assert_eq!(clean_linux_comm("Unknown\n"), None);
}

#[test]
fn looks_up_live_tcp_and_udp_sockets_for_current_process() {
    assert!(
        lookup_socket_processes(&[])
            .expect("空查询不得失败")
            .is_empty()
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("绑定本地 TCP listener 失败");
    let listener_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(listener_addr).expect("连接本地 TCP listener 失败");
    let (_accepted, _) = listener.accept().expect("接收本地 TCP 连接失败");
    let client_local = client.local_addr().unwrap();
    let client_remote = client.peer_addr().unwrap();

    let udp_exact = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("绑定精确 UDP socket 失败");
    let udp_exact_addr = udp_exact.local_addr().unwrap();

    let udp_wildcard =
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("绑定通配 UDP socket 失败");
    let udp_wildcard_port = udp_wildcard.local_addr().unwrap().port();
    let udp_wildcard_query_addr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_wildcard_port);

    let unbound_tcp = SocketQuery::tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2),
    );
    let unbound_udp = SocketQuery::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));

    let results = lookup_socket_processes(&[
        SocketQuery::tcp(client_local, client_remote),
        SocketQuery::udp(udp_exact_addr),
        SocketQuery::udp(udp_wildcard_query_addr),
        unbound_tcp,
        unbound_udp,
    ])
    .expect("批量查询本进程 socket 失败");
    assert_eq!(results.len(), 5);

    let current_pid = std::process::id();
    let current_exe = std::env::current_exe().expect("获取当前可执行文件路径失败");
    let expected_name = current_exe
        .file_name()
        .and_then(|s| s.to_str())
        .expect("当前测试可执行文件名无效");
    let canonical_exe = std::fs::canonicalize(&current_exe).unwrap_or_else(|_| current_exe.clone());

    for (idx, item) in results[..3].iter().enumerate() {
        let identity = item
            .as_ref()
            .unwrap_or_else(|| panic!("第 {idx} 项实时 socket 未查到当前进程"));
        assert_eq!(identity.pid, current_pid);
        assert_eq!(identity.name, expected_name);
        let returned_path = identity
            .path
            .as_deref()
            .expect("当前进程自身应返回完整可执行文件路径");
        let canonical_returned =
            std::fs::canonicalize(returned_path).unwrap_or_else(|_| PathBuf::from(returned_path));
        assert_eq!(canonical_returned, canonical_exe);
    }

    assert_eq!(results[3], None);
    assert_eq!(results[4], None);
}

#[cfg(target_os = "windows")]
#[test]
fn windows_system_and_invalid_pids_follow_fallback_policy() {
    assert_eq!(windows::resolve_process_identity(0), None);
    assert_eq!(
        windows::resolve_process_identity(4),
        Some(ProcessIdentity {
            pid: 4,
            name: "System".to_owned(),
            path: None,
        })
    );
    assert_eq!(windows::resolve_process_identity(u32::MAX), None);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_long_process_name_child_helper() {
    use std::io::Read;
    if std::env::var_os("VAGUE_MACOS_LONG_NAME_CHILD").is_none() {
        return;
    }
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("子进程绑定 UDP 失败");
    let port = sock.local_addr().unwrap().port();
    println!("PORT={port}");
    let mut buf = [0u8; 1];
    let _ = std::io::stdin().read(&mut buf);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_preserves_process_name_longer_than_31_bytes() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let current_exe = std::env::current_exe().expect("获取测试二进制失败");
    let long_name = "vague_long_process_name_exceeding_thirty_one_bytes_probe";
    assert!(long_name.len() > 31);

    let temp_dir = std::env::temp_dir().join(format!(
        "vague_macos_long_name_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let long_exe = temp_dir.join(long_name);
    std::fs::copy(&current_exe, &long_exe).expect("复制测试二进制失败");

    let mut child = Command::new(&long_exe)
        .arg("--exact")
        .arg("socket_process::tests::macos_long_process_name_child_helper")
        .arg("--nocapture")
        .env("VAGUE_MACOS_LONG_NAME_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("启动长名称子进程失败");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let port: u16 = loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("读取子进程输出失败");
        assert!(n > 0, "子进程未输出端口即退出");
        if let Some(rest) = line.trim().strip_prefix("PORT=") {
            break rest.parse().expect("解析子进程端口失败");
        }
    };

    let query = SocketQuery::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    let results = lookup_socket_processes(&[query]).expect("macOS 长进程名反查失败");
    let identity = results[0].as_ref().expect("未查到长进程名子进程");
    assert_eq!(identity.pid, child.id());
    assert_eq!(identity.name, long_name);
    let returned_path = identity.path.as_deref().expect("应返回完整可执行文件路径");
    let canonical_long = std::fs::canonicalize(&long_exe).unwrap_or_else(|_| long_exe.clone());
    let canonical_returned =
        std::fs::canonicalize(returned_path).unwrap_or_else(|_| PathBuf::from(returned_path));
    assert_eq!(canonical_returned, canonical_long);

    drop(child.stdin.take());
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&temp_dir);
}
