use std::io;
use std::path::PathBuf;

/// DNS 防泄漏规则安装所需的 TUN 和应用信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsLeakFilterConfig {
    pub tun_name: String,
    pub route_interface_index: u32,
    pub app_paths: Vec<PathBuf>,
}

enum Backend {
    #[cfg(target_os = "linux")]
    Linux(Option<crate::platform::firewall::linux::LinuxFirewall>),
    #[cfg(target_os = "windows")]
    Windows(crate::platform::firewall::windows::WindowsFirewall),
    #[cfg(target_os = "macos")]
    Macos,
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Unsupported,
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

        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            let _ = config;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "当前平台不支持 DNS 防泄漏规则",
            ))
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
            #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
            Backend::Unsupported => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "当前平台不支持 DNS 防泄漏规则清理",
            )),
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
        port: 53,
        v4_target: "198.18.0.2".to_owned(),
        v6_target: "2001:2::2".to_owned(),
    }
}

impl Drop for DnsLeakFilter {
    fn drop(&mut self) {
        let result: io::Result<()> = match &mut self.backend {
            #[cfg(target_os = "linux")]
            Backend::Linux(filter) => filter.take().map_or(Ok(()), |firewall| firewall.close()),
            #[cfg(target_os = "windows")]
            Backend::Windows(filter) => filter.cleanup(),
            #[cfg(target_os = "macos")]
            Backend::Macos => Ok(()),
            #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
            Backend::Unsupported => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "当前平台不支持 DNS 防泄漏规则清理",
            )),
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
