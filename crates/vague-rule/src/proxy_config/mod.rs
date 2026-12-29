pub mod dns;
pub mod geodata;
pub mod listener;

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::Context;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

pub use dns::{
    DEFAULT_CLASH_ECH_DNS, DEFAULT_DNS_PORT, DEFAULT_DNS_SERVER, DEFAULT_POLLUTED_DNS_SERVER,
    DNS_RECOMMENDED_MAX_SERVERS, DnsConfig, OutboundPriority, default_clash_ech_dns,
    default_direct_domains, default_dns_servers, default_polluted_dns_servers,
    has_too_many_dns_servers, normalize_clash_ech_dns_list, normalize_dns_config,
    normalize_dns_domain_list, normalize_dns_server_list, parse_clash_ech_dns,
    parse_dns_domain_rule, parse_dns_server_addr, parse_dns_server_socket_addr,
    validate_dns_config,
};
pub use geodata::{
    DEFAULT_GEODATA_UPDATE_INTERVAL_DAYS, DEFAULT_GEOIP_URL, DEFAULT_GEOSITE_URL,
    GEODATA_MAX_UPDATE_INTERVAL_DAYS, GeoDataConfig, normalize_geodata_config,
    validate_geodata_config, validate_geodata_url,
};
pub use listener::{
    ProxyListenerConfig, RoutingMode, TUN_MTU_MAX, TUN_MTU_MIN, parse_bind_address, parse_ip_cidr,
    system_proxy_host, validate_proxy_port,
};

/// 默认 IPv4 Fake-IP 地址池 CIDR。
pub const DEFAULT_FAKE_IPV4_POOL: &str = "198.18.0.0/15";
/// 默认 IPv6 Fake-IP 地址池 CIDR。
pub const DEFAULT_FAKE_IPV6_POOL: &str = "2001:2::/48";

const FAKE_IPV4_MIN_PREFIX: u8 = 8;
const FAKE_IPV4_MAX_PREFIX: u8 = 20;
const FAKE_IPV6_MIN_PREFIX: u8 = 32;
const FAKE_IPV6_MAX_PREFIX: u8 = 116;
const FAKE_IPV6_MAX_SPAN_BITS: u32 = 80;
const FAKE_IP_ALLOC_OFFSET: u128 = 10;

const RESERVED_V4_CIDRS: &[Ipv4Net] = &[
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

const RESERVED_V6_CIDRS: &[Ipv6Net] = &[
    Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 128),
    Ipv6Net::new_assert(Ipv6Addr::LOCALHOST, 128),
    Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// 设置页排除网段默认值。
pub const DEFAULT_TUN_EXCLUDE_ADDRESS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
];

// 设置页跳过代理默认值，分隔符由平台转换层负责处理。
#[cfg(target_os = "windows")]
pub const DEFAULT_PROXY_BYPASS_LIST: &[&str] = &[
    "localhost",
    "127.*",
    "192.168.*",
    "10.*",
    "172.16.*",
    "172.17.*",
    "172.18.*",
    "172.19.*",
    "172.20.*",
    "172.21.*",
    "172.22.*",
    "172.23.*",
    "172.24.*",
    "172.25.*",
    "172.26.*",
    "172.27.*",
    "172.28.*",
    "172.29.*",
    "172.30.*",
    "172.31.*",
    "<local>",
];

#[cfg(target_os = "linux")]
pub const DEFAULT_PROXY_BYPASS_LIST: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "::1",
];

#[cfg(target_os = "macos")]
pub const DEFAULT_PROXY_BYPASS_LIST: &[&str] = &[
    "127.0.0.1",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "localhost",
    "*.local",
    "*.crashlytics.com",
    "<local>",
];

fn default_true() -> bool {
    true
}

fn default_fake_ipv4_pool() -> String {
    DEFAULT_FAKE_IPV4_POOL.to_owned()
}

fn default_fake_ipv6_pool() -> String {
    DEFAULT_FAKE_IPV6_POOL.to_owned()
}

/// 运行时派生后的双栈 Fake-IP 地址池（单一真值源）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeIpPools {
    v4_network: Ipv4Addr,
    v4_prefix: u8,
    v6_network: Ipv6Addr,
    v6_prefix: u8,
}

impl Default for FakeIpPools {
    fn default() -> Self {
        Self {
            v4_network: Ipv4Addr::new(198, 18, 0, 0),
            v4_prefix: 15,
            v6_network: Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0),
            v6_prefix: 48,
        }
    }
}

impl FakeIpPools {
    /// 从已解析归一化的 IPv4/IPv6 网段构造派生池。
    pub fn from_nets(v4: Ipv4Net, v6: Ipv6Net) -> Self {
        let v4 = v4.trunc();
        let v6 = v6.trunc();
        Self {
            v4_network: v4.network(),
            v4_prefix: v4.prefix_len(),
            v6_network: v6.network(),
            v6_prefix: v6.prefix_len(),
        }
    }

    /// 从 `TunConfig` 解析、校验并构造双栈 Fake-IP 地址池。
    pub fn try_from_tun_config(tun: &TunConfig) -> anyhow::Result<Self> {
        let v4 = parse_fake_ipv4_pool(&tun.fake_ipv4_pool).map_err(|e| anyhow::anyhow!(e))?;
        let v6 = parse_fake_ipv6_pool(&tun.fake_ipv6_pool).map_err(|e| anyhow::anyhow!(e))?;
        Ok(Self::from_nets(v4, v6))
    }

    pub fn v4_cidr(&self) -> (Ipv4Addr, u8) {
        (self.v4_network, self.v4_prefix)
    }

    pub fn v6_cidr(&self) -> (Ipv6Addr, u8) {
        (self.v6_network, self.v6_prefix)
    }

    pub fn v4_network(&self) -> Ipv4Addr {
        self.v4_network
    }

    pub fn v6_network(&self) -> Ipv6Addr {
        self.v6_network
    }

    pub fn v4_broadcast(&self) -> Ipv4Addr {
        let net = u32::from(self.v4_network);
        let mask = if self.v4_prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.v4_prefix)
        };
        Ipv4Addr::from(net | !mask)
    }

    pub fn v6_broadcast(&self) -> Ipv6Addr {
        let net = u128::from(self.v6_network);
        let mask = if self.v6_prefix == 0 {
            0
        } else {
            u128::MAX << (128 - self.v6_prefix)
        };
        Ipv6Addr::from(net | !mask)
    }

    pub fn tun_ipv4_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.v4_network).saturating_add(1))
    }

    pub fn tun_ipv4_dns(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.v4_network).saturating_add(2))
    }

    pub fn alloc_v4_start(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.v4_network).saturating_add(FAKE_IP_ALLOC_OFFSET as u32))
    }

    pub fn alloc_v4_end(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.v4_broadcast()).saturating_sub(1))
    }

    pub fn tun_ipv6_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.v6_network).saturating_add(1))
    }

    pub fn tun_ipv6_dns(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.v6_network).saturating_add(2))
    }

    pub fn alloc_v6_start(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.v6_network).saturating_add(FAKE_IP_ALLOC_OFFSET))
    }

    pub fn alloc_v6_end(&self) -> Ipv6Addr {
        let base = u128::from(self.v6_network);
        let raw_broadcast = u128::from(self.v6_broadcast());
        let capped = base.saturating_add((1u128 << FAKE_IPV6_MAX_SPAN_BITS) - 1);
        Ipv6Addr::from(raw_broadcast.min(capped))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let mask = if self.v4_prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.v4_prefix)
                };
                (u32::from(v4) & mask) == (u32::from(self.v4_network) & mask)
            }
            IpAddr::V6(v6) => {
                let mask = if self.v6_prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.v6_prefix)
                };
                (u128::from(v6) & mask) == (u128::from(self.v6_network) & mask)
            }
        }
    }

    /// 判断地址是否落在可分配 Fake-IP 范围内（不含 TUN 本机与 DNS endpoint）。
    pub fn contains_allocatable(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                value >= u32::from(self.alloc_v4_start())
                    && value <= u32::from(self.alloc_v4_end())
            }
            IpAddr::V6(v6) => {
                let value = u128::from(v6);
                value >= u128::from(self.alloc_v6_start())
                    && value <= u128::from(self.alloc_v6_end())
            }
        }
    }
}

fn v4_nets_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn v6_nets_overlap(a: Ipv6Net, b: Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// 解析、校验并归零归一化 IPv4 Fake-IP 地址池 CIDR。
pub fn parse_fake_ipv4_pool(raw: &str) -> Result<Ipv4Net, String> {
    if raw.chars().any(char::is_control) {
        return Err("IPv4 Fake-IP 地址池包含非法控制字符".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("IPv4 Fake-IP 地址池不能为空".to_owned());
    }
    let parsed = trimmed
        .parse::<Ipv4Net>()
        .map_err(|_| format!("IPv4 Fake-IP 地址池 CIDR 格式无效：{trimmed}"))?;
    let prefix = parsed.prefix_len();
    if !(FAKE_IPV4_MIN_PREFIX..=FAKE_IPV4_MAX_PREFIX).contains(&prefix) {
        return Err(format!(
            "IPv4 Fake-IP 地址池前缀长度必须在 /{FAKE_IPV4_MIN_PREFIX}–/{FAKE_IPV4_MAX_PREFIX} 之间：{trimmed}"
        ));
    }
    let normalized = parsed.trunc();
    for &reserved in RESERVED_V4_CIDRS {
        if v4_nets_overlap(normalized, reserved) {
            return Err(format!(
                "IPv4 Fake-IP 地址池不能与保留网段 {reserved} 重叠：{normalized}"
            ));
        }
    }
    Ok(normalized)
}

/// 解析、校验并归零归一化 IPv6 Fake-IP 地址池 CIDR。
pub fn parse_fake_ipv6_pool(raw: &str) -> Result<Ipv6Net, String> {
    if raw.chars().any(char::is_control) {
        return Err("IPv6 Fake-IP 地址池包含非法控制字符".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("IPv6 Fake-IP 地址池不能为空".to_owned());
    }
    let parsed = trimmed
        .parse::<Ipv6Net>()
        .map_err(|_| format!("IPv6 Fake-IP 地址池 CIDR 格式无效：{trimmed}"))?;
    let prefix = parsed.prefix_len();
    if !(FAKE_IPV6_MIN_PREFIX..=FAKE_IPV6_MAX_PREFIX).contains(&prefix) {
        return Err(format!(
            "IPv6 Fake-IP 地址池前缀长度必须在 /{FAKE_IPV6_MIN_PREFIX}–/{FAKE_IPV6_MAX_PREFIX} 之间：{trimmed}"
        ));
    }
    let normalized = parsed.trunc();
    for &reserved in RESERVED_V6_CIDRS {
        if v6_nets_overlap(normalized, reserved) {
            return Err(format!(
                "IPv6 Fake-IP 地址池不能与保留网段 {reserved} 重叠：{normalized}"
            ));
        }
    }
    Ok(normalized)
}

/// 校验 `TunConfig` 中的双栈 Fake-IP 地址池配置。
pub fn validate_tun_fake_ip_pools(tun: &TunConfig) -> anyhow::Result<()> {
    parse_fake_ipv4_pool(&tun.fake_ipv4_pool).map_err(|e| anyhow::anyhow!(e))?;
    parse_fake_ipv6_pool(&tun.fake_ipv6_pool).map_err(|e| anyhow::anyhow!(e))?;
    Ok(())
}

/// 返回默认系统代理跳过列表副本。
pub fn default_proxy_bypass_list() -> Vec<String> {
    DEFAULT_PROXY_BYPASS_LIST
        .iter()
        .copied()
        .map(String::from)
        .collect()
}

/// 返回默认 TUN 排除网段副本。
pub fn default_exclude_address() -> Vec<String> {
    DEFAULT_TUN_EXCLUDE_ADDRESS
        .iter()
        .copied()
        .map(String::from)
        .collect()
}

/// 应用代理监听、QUIC 代理拦截和跳过代理设置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub allow_lan: bool,
    pub bind_address: String,
    pub port: u16,
    pub bypass_list: Vec<String>,
    #[serde(default = "default_true")]
    pub block_quic_proxy: bool,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port: 7890,
            bypass_list: default_proxy_bypass_list(),
            block_quic_proxy: true,
        }
    }
}

/// TUN 段配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    pub device: String,
    pub mtu: u32,
    pub exclude_address: Vec<String>,
    #[serde(default = "default_fake_ipv4_pool")]
    pub fake_ipv4_pool: String,
    #[serde(default = "default_fake_ipv6_pool")]
    pub fake_ipv6_pool: String,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            device: "vague".to_owned(),
            mtu: 9000,
            exclude_address: default_exclude_address(),
            fake_ipv4_pool: default_fake_ipv4_pool(),
            fake_ipv6_pool: default_fake_ipv6_pool(),
        }
    }
}

/// 代理配置（独立持久化至 `data/proxy-config.yaml`，顶层含 `routing_mode`、`proxy`、`tun`、`dns`、`geodata`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    #[serde(default)]
    pub routing_mode: RoutingMode,
    pub proxy: ProxySettings,
    pub tun: TunConfig,
    pub dns: DnsConfig,
    pub geodata: GeoDataConfig,
}

/// 归一化代理配置中的 TUN 设备名、Fake-IP 地址池、DNS 列表与 GeoData URL 字段（非法 CIDR 保留原文本供回显错误）。
pub fn normalize_proxy_config(config: &mut ProxyConfig) {
    let device = config.tun.device.trim();
    config.tun.device = if device.is_empty() {
        "vague".to_owned()
    } else {
        device.to_owned()
    };
    if let Ok(net) = parse_fake_ipv4_pool(&config.tun.fake_ipv4_pool) {
        config.tun.fake_ipv4_pool = net.to_string();
    }
    if let Ok(net) = parse_fake_ipv6_pool(&config.tun.fake_ipv6_pool) {
        config.tun.fake_ipv6_pool = net.to_string();
    }
    normalize_dns_config(&mut config.dns);
    normalize_geodata_config(&mut config.geodata);
}

/// 校验代理配置（`proxy`、`tun`、`dns` 与 `geodata` 唯一校验点）。
pub fn validate_proxy_config(config: &ProxyConfig) -> anyhow::Result<()> {
    validate_proxy_port(config.proxy.port).map_err(|error| anyhow::anyhow!(error))?;
    parse_bind_address(config.proxy.allow_lan, &config.proxy.bind_address)
        .map_err(|error| anyhow::anyhow!(error))?;
    if !(TUN_MTU_MIN..=TUN_MTU_MAX).contains(&config.tun.mtu) {
        anyhow::bail!(
            "TUN MTU 必须在 {TUN_MTU_MIN} 到 {TUN_MTU_MAX} 之间：{}",
            config.tun.mtu
        );
    }
    for address in &config.tun.exclude_address {
        if parse_ip_cidr(address).is_none() {
            anyhow::bail!("TUN 排除网段 CIDR 格式无效：{address}");
        }
    }
    validate_tun_fake_ip_pools(&config.tun)?;
    validate_dns_config(&config.dns)?;
    validate_geodata_config(&config.geodata)
}

/// 从磁盘加载并校验 `data/proxy-config.yaml`；文件不存在时仅返回默认值不写盘。
pub fn load_proxy_config(path: &Path) -> anyhow::Result<ProxyConfig> {
    let text = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ProxyConfig::default());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("读取代理配置失败（{}）", path.display()));
        }
    };
    let mut config: ProxyConfig = serde_saphyr::from_str(&text)
        .with_context(|| format!("解析代理配置 YAML 失败（{}）", path.display()))?;
    validate_proxy_config(&config)?;
    normalize_proxy_config(&mut config);
    Ok(config)
}

#[cfg(test)]
#[path = "proxy_config_test.rs"]
mod tests;
