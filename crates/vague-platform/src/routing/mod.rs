//! 三端底层路由读取、会话过滤与接管路由生命周期管理。

#[cfg(target_os = "linux")]
mod linux;
pub mod takeover;

use std::io;
use std::sync::OnceLock;

use route_manager::Route;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use route_manager::RouteKind;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use route_manager::RouteManager;

use crate::tun;

static IPV6_STACK_AVAILABLE: OnceLock<bool> = OnceLock::new();

/// 启动后检测并缓存一次本机 IPv6 协议栈是否可用。
pub fn is_ipv6_stack_available() -> bool {
    *IPV6_STACK_AVAILABLE.get_or_init(detect_ipv6_stack_available)
}

fn detect_ipv6_stack_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let socket_ok =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).is_ok();
        ipv6_stack_available_from_linux(
            socket_ok,
            std::fs::read_to_string("/proc/net/if_inet6"),
        )
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        std::net::UdpSocket::bind(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            0,
            0,
            0,
        ))
        .is_ok()
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn ipv6_stack_available_from_linux(
    socket_ok: bool,
    proc_result: io::Result<String>,
) -> bool {
    if !socket_ok {
        return false;
    }
    match proc_result {
        Ok(content) => !content.trim().is_empty(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(_) => socket_ok,
    }
}

/// 读取当前系统路由表（Linux 在 IPv6 协议栈不可用时跳过 IPv6 dump）。
pub fn list_routes() -> io::Result<Vec<Route>> {
    #[cfg(target_os = "linux")]
    {
        linux::list_routes(is_ipv6_stack_available())
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let mut manager = RouteManager::new()?;
        manager.list()
    }
}

/// 剔除当前 TUN 会话接口自身的路由，保留其他 TUN/VPN 的路由。
pub fn filter_session_routes(routes: Vec<Route>, identity: &tun::Identity) -> Vec<Route> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        routes
            .into_iter()
            .filter(|route| route.if_index() != Some(identity.if_index))
            .collect()
    }
    #[cfg(target_os = "windows")]
    {
        routes
            .into_iter()
            .filter(|route| {
                route.luid() != Some(identity.luid)
                    && !(route.luid().is_none() && route.if_index() == Some(identity.if_index))
            })
            .collect()
    }
}

/// 判断给定路由是否可作为直连出接口选路的转发候选。
pub fn route_is_forwarding_candidate(route: &Route) -> bool {
    #[cfg(target_os = "linux")]
    {
        route.source_prefix() == 0 && route.kind() == RouteKind::Unicast
    }
    #[cfg(target_os = "macos")]
    {
        route.kind() == RouteKind::Unicast
    }
    #[cfg(target_os = "windows")]
    {
        let _ = route;
        true
    }
}

/// 判断路由变更监听错误是否属于 macOS 重复路由事件（可触发刷新并继续监听）。
pub fn is_duplicate_route_event(error: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    {
        error.kind() == io::ErrorKind::AlreadyExists
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = error;
        false
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
