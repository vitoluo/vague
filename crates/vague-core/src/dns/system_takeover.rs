use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

#[cfg(not(target_os = "macos"))]
use std::net::IpAddr;

#[cfg(target_os = "macos")]
use super::system_takeover_macos::MacosTunDnsLease;

#[cfg(not(target_os = "macos"))]
use osdns::{
    Capabilities, ConflictPolicy, DnsConfig, DnsManager, DnsScope, InterfaceSelector, Lease,
};

#[cfg(not(target_os = "macos"))]
const DNS_OWNER: &str = "com.vito.vague.system-dns";

/// 按当前平台的可验证能力构建 TUN DNS 接管请求。
#[derive(Clone)]
pub struct SystemDnsTakeover {
    #[cfg(not(target_os = "macos"))]
    manager: DnsManager,
    #[cfg(not(target_os = "macos"))]
    config: DnsConfig,
    #[cfg(target_os = "macos")]
    interface_index: u32,
    #[cfg(target_os = "macos")]
    interface_name: String,
    #[cfg(target_os = "macos")]
    ipv4_dns: Ipv4Addr,
    #[cfg(target_os = "macos")]
    ipv6_dns: Ipv6Addr,
}

/// 持有当前 TUN 会话的系统 DNS 接管资源。
pub struct SystemDnsLease {
    inner: SystemDnsLeaseKind,
}

enum SystemDnsLeaseKind {
    #[cfg(not(target_os = "macos"))]
    OsDns(Lease),
    #[cfg(target_os = "macos")]
    Macos(MacosTunDnsLease),
}

impl SystemDnsTakeover {
    pub fn prepare(
        interface_index: u32,
        interface_name: &str,
        ipv4_dns: Ipv4Addr,
        ipv6_dns: Ipv6Addr,
    ) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        {
            validate_macos_interface_name(interface_name)?;
            Ok(Self {
                interface_index,
                interface_name: interface_name.to_owned(),
                ipv4_dns,
                ipv6_dns,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = interface_name;
            let manager = build_manager()?;
            let capabilities = manager
                .capabilities()
                .map_err(|error| osdns_error("读取系统 DNS 后端能力失败", error))?;
            let config =
                build_config(&manager, interface_index, &capabilities, ipv4_dns, ipv6_dns)?;

            Ok(Self { manager, config })
        }
    }

    pub fn apply(&self) -> io::Result<SystemDnsLease> {
        #[cfg(target_os = "macos")]
        let lease = SystemDnsLeaseKind::Macos(MacosTunDnsLease::install(
            self.interface_name.clone(),
            self.interface_index,
            self.ipv4_dns,
            self.ipv6_dns,
        )?);

        #[cfg(not(target_os = "macos"))]
        let lease = {
            if let Err(error) = self.manager.recover_stale() {
                crate::log::warning(format_args!(
                    "恢复遗留系统 DNS 租约失败，继续应用系统 DNS 配置：{error}"
                ));
            }
            let lease = self
                .manager
                .apply(&self.config)
                .map_err(|error| osdns_error("应用系统 DNS 接管配置失败", error))?;
            SystemDnsLeaseKind::OsDns(lease)
        };

        if let Err(error) = self.flush_cache() {
            crate::log::warning(format_args!("应用系统 DNS 后清理缓存失败：{error}"));
        }
        Ok(SystemDnsLease { inner: lease })
    }

    pub fn restore(&self, lease: &mut Option<SystemDnsLease>) -> io::Result<()> {
        let had_lease = lease.is_some();
        let result = restore_lease(lease);
        if result.is_ok()
            && had_lease
            && let Err(error) = self.flush_cache()
        {
            crate::log::warning(format_args!("恢复系统 DNS 后清理缓存失败：{error}"));
        }
        result
    }

    pub fn flush_cache(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            flush_macos_cache()
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.manager
                .flush_cache()
                .map_err(|error| io::Error::other(format!("清理系统 DNS 缓存失败：{error}")))
        }
    }
}

#[cfg(target_os = "macos")]
fn validate_macos_interface_name(interface_name: &str) -> io::Result<()> {
    let suffix = interface_name
        .strip_prefix("utun")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "macOS TUN 接口名称无效"))?;
    if !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS TUN 接口名称无效",
        ))
    }
}

fn restore_lease(lease: &mut Option<SystemDnsLease>) -> io::Result<()> {
    let Some(current) = lease.take() else {
        return Ok(());
    };

    match current.inner {
        #[cfg(not(target_os = "macos"))]
        SystemDnsLeaseKind::OsDns(current) => match current.restore() {
            Ok(()) => Ok(()),
            Err(failure) => {
                let error = failure.error.to_string();
                *lease = Some(SystemDnsLease {
                    inner: SystemDnsLeaseKind::OsDns(failure.lease),
                });
                Err(io::Error::other(format!("恢复系统 DNS 租约失败：{error}")))
            }
        },
        #[cfg(target_os = "macos")]
        SystemDnsLeaseKind::Macos(mut current) => match current.restore() {
            Ok(()) => Ok(()),
            Err(error) => {
                *lease = Some(SystemDnsLease {
                    inner: SystemDnsLeaseKind::Macos(current),
                });
                Err(error)
            }
        },
    }
}

#[cfg(target_os = "macos")]
fn flush_macos_cache() -> io::Result<()> {
    crate::platform::dns::flush_cache()
}

#[cfg(not(target_os = "macos"))]
fn build_manager() -> io::Result<DnsManager> {
    match DnsManager::builder()
        .owner(DNS_OWNER)
        .conflict_policy(ConflictPolicy::Enforce)
        .build()
    {
        Ok(manager) => Ok(manager),
        Err(osdns::Error::Unsupported { .. }) => DnsManager::builder()
            .owner(DNS_OWNER)
            .build()
            .map_err(|error| osdns_error("创建协作式系统 DNS 管理器失败", error)),
        Err(error) => Err(osdns_error("创建系统 DNS 管理器失败", error)),
    }
}

#[cfg(not(target_os = "macos"))]
fn base_config(scope: DnsScope, ipv4_dns: Ipv4Addr, ipv6_dns: Ipv6Addr) -> osdns::DnsConfigBuilder {
    // .1/::1 是 TUN 本机地址；系统 DNS 指向路由进 TUN 的对端地址。
    DnsConfig::builder(scope)
        .nameserver(IpAddr::V4(ipv4_dns))
        .nameserver(IpAddr::V6(ipv6_dns))
}

#[cfg(not(target_os = "macos"))]
fn build_config(
    manager: &DnsManager,
    interface_index: u32,
    capabilities: &Capabilities,
    ipv4_dns: Ipv4Addr,
    ipv6_dns: Ipv6Addr,
) -> io::Result<DnsConfig> {
    let interface_config =
        if capabilities.per_interface_dns && interface_supports_default_route(capabilities) {
            let mut builder = base_config(interface_scope(interface_index), ipv4_dns, ipv6_dns);

            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if capabilities.split_dns {
                // Linux 和 Windows 可用根路由域表达接口默认 DNS 路由。
                builder = builder.routing_domain(".");
            }

            if capabilities.default_route {
                builder = builder.default_route(true);
            }

            Some(
                builder
                    .build()
                    .map_err(|error| osdns_error("构建接口级系统 DNS 配置失败", error)),
            )
        } else {
            None
        };

    if let Some(interface_config) = interface_config {
        match interface_config {
            Ok(config) => match manager.validate(&config) {
                Ok(()) => return Ok(config),
                Err(error) if !capabilities.global_dns => {
                    return Err(osdns_error("校验接口级系统 DNS 接管配置失败", error));
                }
                Err(_) => {}
            },
            Err(error) if !capabilities.global_dns => return Err(error),
            Err(_) => {}
        }
    }

    if capabilities.global_dns {
        let config = base_config(DnsScope::Global, ipv4_dns, ipv6_dns)
            .build()
            .map_err(|error| osdns_error("构建全局系统 DNS 配置失败", error))?;
        manager
            .validate(&config)
            .map_err(|error| osdns_error("校验全局系统 DNS 接管配置失败", error))?;
        return Ok(config);
    }

    Err(unsupported_capability(
        &capabilities.backend,
        "接口默认路由 DNS 或全局 DNS",
    ))
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn interface_scope(interface_index: u32) -> DnsScope {
    DnsScope::Interface(InterfaceSelector::Index(interface_index))
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn interface_scope(_interface_index: u32) -> DnsScope {
    DnsScope::Global
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn interface_supports_default_route(capabilities: &Capabilities) -> bool {
    capabilities.default_route || capabilities.split_dns
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn interface_supports_default_route(_capabilities: &Capabilities) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn unsupported_capability(backend: &osdns::BackendKind, capability: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("osdns 后端 {backend:?} 不支持所需的 {capability} 能力"),
    )
}

#[cfg(not(target_os = "macos"))]
fn osdns_error(context: &str, error: osdns::Error) -> io::Error {
    let kind = match &error {
        osdns::Error::Unsupported { .. } | osdns::Error::UnsupportedPlatform { .. } => {
            io::ErrorKind::Unsupported
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("{context}：{error}"))
}

#[cfg(all(test, target_os = "macos"))]
#[path = "system_takeover_test.rs"]
mod tests;
