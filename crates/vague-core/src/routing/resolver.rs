use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
};

use anyhow::{Result, anyhow, bail};
use dnsbox::{Message, Rcode, rdata::RData};

use crate::dns::DnsResolver;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;

// 过滤范围与 Fake-IP 地址池保持一致，避免将虚拟地址误用于真实路由判断。
const FAKE_IPV4_START: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);
const FAKE_IPV4_END_EXCLUSIVE: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 255);
const FAKE_IPV6_START: Ipv6Addr = Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 10);
const FAKE_IPV6_END_EXCLUSIVE: Ipv6Addr = Ipv6Addr::new(0x2001, 2, 0, 1, 0, 0, 0, 0);

/// 域名解析目标地址族提示。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IpFamily {
    V4,
    V6,
}

/// 异步域名解析返回 Future 类型。
pub type ResolveFuture = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'static>>;

/// 路由引擎使用的异步域名解析抽象。
pub trait DomainResolver: Send + Sync {
    /// 解析指定域名并返回真实 IP 列表；传入地址族提示时仅查询对应记录类型。
    fn resolve(&self, domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture;
}

/// 基于内部 `DnsResolver` 的默认域名解析适配器。
#[derive(Clone)]
pub struct CoreDnsDomainResolver {
    dns: Arc<DnsResolver>,
}

impl CoreDnsDomainResolver {
    /// 使用共享 DNS 解析器创建适配器。
    pub fn new(dns: Arc<DnsResolver>) -> Self {
        Self { dns }
    }
}

impl DomainResolver for CoreDnsDomainResolver {
    fn resolve(&self, domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture {
        let dns = Arc::clone(&self.dns);
        let domain = domain.to_owned();
        Box::pin(async move {
            match family_hint {
                Some(IpFamily::V4) => query_family(&dns, &domain, DNS_TYPE_A).await,
                Some(IpFamily::V6) => query_family(&dns, &domain, DNS_TYPE_AAAA).await,
                None => {
                    let (v4_res, v6_res) = tokio::join!(
                        query_family(&dns, &domain, DNS_TYPE_A),
                        query_family(&dns, &domain, DNS_TYPE_AAAA),
                    );
                    merge_dual_stack_results(v4_res, v6_res)
                }
            }
        })
    }
}

async fn query_family(dns: &DnsResolver, domain: &str, qtype: u16) -> Result<Vec<IpAddr>> {
    let response = dns.query_real(domain, qtype).await?;
    extract_real_ips(&response.wire, qtype)
}

fn extract_real_ips(wire: &[u8], qtype: u16) -> Result<Vec<IpAddr>> {
    let message = Message::parse_validated(wire)?;
    let rcode = message
        .effective_rcode()
        .map_err(|error| anyhow!("解析 DNS 响应码失败：{error}"))?;
    if rcode != Rcode::NOERROR {
        bail!("真实 DNS 查询返回非 NOERROR 状态：{rcode}");
    }

    let mut addresses = Vec::new();
    for record in message.answers() {
        let record = record?;
        let address = match record.data()? {
            RData::A(answer) if qtype == DNS_TYPE_A => IpAddr::V4(answer.addr),
            RData::Aaaa(answer) if qtype == DNS_TYPE_AAAA => IpAddr::V6(answer.addr),
            _ => continue,
        };
        if !in_fake_ip_pool(address) && !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

fn merge_dual_stack_results(
    v4_res: Result<Vec<IpAddr>>,
    v6_res: Result<Vec<IpAddr>>,
) -> Result<Vec<IpAddr>> {
    match (v4_res, v6_res) {
        (Ok(mut v4), Ok(v6)) => {
            for ip in v6 {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
            Ok(v4)
        }
        (Ok(v4), Err(v6_err)) => {
            crate::log::debug(format_args!(
                "双栈域名解析中 AAAA 查询失败，沿用 IPv4 结果 flow_id={}：{v6_err}",
                crate::flow_log::flow_id_label(None),
            ));
            Ok(v4)
        }
        (Err(v4_err), Ok(v6)) => {
            crate::log::debug(format_args!(
                "双栈域名解析中 A 查询失败，沿用 IPv6 结果 flow_id={}：{v4_err}",
                crate::flow_log::flow_id_label(None),
            ));
            Ok(v6)
        }
        (Err(v4_err), Err(v6_err)) => Err(anyhow!("双栈域名解析均失败：A={v4_err}；AAAA={v6_err}")),
    }
}

pub(crate) fn in_fake_ip_pool(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let value = u32::from(address);
            value >= u32::from(FAKE_IPV4_START) && value < u32::from(FAKE_IPV4_END_EXCLUSIVE)
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            value >= u128::from(FAKE_IPV6_START) && value < u128::from(FAKE_IPV6_END_EXCLUSIVE)
        }
    }
}

#[cfg(test)]
#[path = "resolver_test.rs"]
mod tests;
