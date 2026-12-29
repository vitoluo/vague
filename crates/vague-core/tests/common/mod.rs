#![allow(dead_code, reason = "集成测试公共辅助模块由多个测试 crate 按需引用其中子集")]

use std::sync::OnceLock;

/// 全局监听器集成测试锁，防止同一进程内并发启动/停止全局代理监听相互干扰。
pub fn listener_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::const_new(()))
}

/// 分配相邻的控制器端口与监听端口，避免全局端口冲突。
pub async fn bind_test_listener_pair() -> (tokio::net::TcpListener, u16) {
    for _ in 0..64 {
        let controller_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let controller_port = controller_probe.local_addr().unwrap().port();
        let Some(listener_port) = controller_port.checked_add(1) else {
            continue;
        };
        if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", listener_port)).await {
            drop(controller_probe);
            return (listener, controller_port);
        }
    }
    panic!("无法分配测试用相邻控制器与SS端口");
}

/// 分配同时可用于 TCP 和 UDP 绑定的回环端口。
pub async fn bindable_tcp_udp_port() -> u16 {
    for _ in 0..64 {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await {
            drop((tcp, udp));
            return port;
        }
    }
    panic!("无法分配测试用TCP/UDP代理端口");
}
