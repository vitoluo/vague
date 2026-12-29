use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// DNS 防泄漏规则安装所需的 TUN 和应用信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsLeakFilterConfig {
    pub tun_name: String,
    pub route_interface_index: u32,
    pub app_paths: Vec<PathBuf>,
    pub v4_target: Ipv4Addr,
    pub v6_target: Option<Ipv6Addr>,
}

enum Backend {
    #[cfg(target_os = "linux")]
    Linux(Option<crate::platform::firewall::linux::LinuxFirewall>),
    #[cfg(target_os = "windows")]
    Windows(crate::platform::firewall::windows::WindowsFirewall),
    #[cfg(target_os = "macos")]
    Macos,
}

/// 持有当前平台 DNS 防泄漏规则的生命周期句柄。
pub struct DnsLeakFilter {
    backend: Backend,
}

impl DnsLeakFilter {
    /// 安装当前平台所需的规则；macOS 按设计不设置防火墙规则。
    pub fn install(config: &DnsLeakFilterConfig) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let firewall = crate::platform::firewall::linux::LinuxFirewall::install(
                linux_firewall_config(config),
            )?;
            Ok(Self {
                backend: Backend::Linux(Some(firewall)),
            })
        }

        #[cfg(target_os = "windows")]
        {
            let firewall = crate::platform::firewall::windows::WindowsFirewall::install(
                windows_firewall_config(config),
            )?;
            Ok(Self {
                backend: Backend::Windows(firewall),
            })
        }

        #[cfg(target_os = "macos")]
        {
            let _ = config;
            Ok(Self {
                backend: Backend::Macos,
            })
        }
    }

    /// 回收当前句柄创建的规则；macOS 无规则可回收。
    pub fn cleanup(&mut self) -> io::Result<()> {
        match &mut self.backend {
            #[cfg(target_os = "linux")]
            Backend::Linux(Some(filter)) => filter.cleanup(),
            #[cfg(target_os = "linux")]
            Backend::Linux(None) => Ok(()),
            #[cfg(target_os = "windows")]
            Backend::Windows(filter) => filter.cleanup(),
            #[cfg(target_os = "macos")]
            Backend::Macos => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_firewall_config(
    config: &DnsLeakFilterConfig,
) -> crate::platform::firewall::linux::LinuxFirewallConfig {
    crate::platform::firewall::linux::LinuxFirewallConfig {
        table_name: "vague_dns".to_owned(),
        chain_name: "dns_guard".to_owned(),
        comment_prefix: "vague:dns-filter:vague_dns".to_owned(),
        allow_interfaces: vec!["lo".to_owned(), config.tun_name.clone()],
        bypass_mark: Some(crate::platform::firewall::linux::DNS_BYPASS_MARK),
        port: 53,
        v4_target: config.v4_target.to_string(),
        v6_target: config.v6_target.map(|ip| ip.to_string()),
    }
}

impl Drop for DnsLeakFilter {
    fn drop(&mut self) {
        let result: io::Result<()> = match &mut self.backend {
            #[cfg(target_os = "linux")]
            Backend::Linux(filter) => filter
                .take()
                .map_or(Ok(()), vague_platform::firewall::linux::LinuxFirewall::close),
            #[cfg(target_os = "windows")]
            Backend::Windows(filter) => filter.cleanup(),
            #[cfg(target_os = "macos")]
            Backend::Macos => Ok(()),
        };
        if let Err(error) = result {
            crate::log::error(format_args!("丢弃 DNS 防泄漏规则时清理失败：{error}"));
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_firewall_config(
    config: &DnsLeakFilterConfig,
) -> crate::platform::firewall::windows::WindowsFirewallConfig {
    crate::platform::firewall::windows::WindowsFirewallConfig {
        sublayer_name: "vague DNS 防泄漏".to_owned(),
        description: "仅限制绕过 TUN 的 TCP/UDP 53 端口流量".to_owned(),
        port: 53,
        allow_app_paths: config.app_paths.clone(),
        next_hop_if_index: config.route_interface_index,
    }
}

#[cfg(test)]
#[path = "leak_filter_test.rs"]
mod tests;
