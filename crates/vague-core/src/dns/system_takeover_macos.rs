use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) struct MacosTunDnsLease {
    inner: Option<crate::platform::dns::MacosSystemDns>,
}

impl MacosTunDnsLease {
    pub(super) fn install(
        interface_name: String,
        interface_index: u32,
        ipv4_dns: Ipv4Addr,
        ipv6_dns: Option<Ipv6Addr>,
    ) -> io::Result<Self> {
        let service_key = format!("State:/Network/Service/com.vito.vague.{interface_name}/DNS");
        let inner = crate::platform::dns::MacosSystemDns::install(
            crate::platform::dns::MacosSystemDnsConfig {
                store_name: "vague-tun-dns".to_owned(),
                service_key,
                interface_name,
                interface_index,
                ipv4_dns,
                ipv6_dns,
            },
            |error| crate::log::warning(format_args!("网络变化后重写 macOS TUN DNS 失败：{error}")),
        )?;
        Ok(Self { inner: Some(inner) })
    }

    pub(super) fn restore(&mut self) -> io::Result<()> {
        let Some(mut inner) = self.inner.take() else {
            return Ok(());
        };
        if let Err(error) = inner.restore() {
            self.inner = Some(inner);
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for MacosTunDnsLease {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            crate::log::error(format_args!("丢弃 macOS TUN DNS 资源时清理失败：{error}"));
        }
    }
}
