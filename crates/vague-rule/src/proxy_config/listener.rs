use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// TUN MTU 最小合法值。
pub const TUN_MTU_MIN: u32 = 1280;
/// TUN MTU 最大合法值。
pub const TUN_MTU_MAX: u32 = u16::MAX as u32;

/// 路由运行模式。
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule = 0,
    Global = 1,
    Direct = 2,
}

impl RoutingMode {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Global,
            2 => Self::Direct,
            _ => Self::Rule,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "rule" => Some(Self::Rule),
            "global" => Some(Self::Global),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

/// 代理入口监听参数，由运行方映射并注入。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyListenerConfig {
    pub allow_lan: bool,
    pub bind_address: String,
    pub port: u16,
}

impl ProxyListenerConfig {
    pub fn new(allow_lan: bool, bind_address: impl Into<String>, port: u16) -> Self {
        Self {
            allow_lan,
            bind_address: bind_address.into(),
            port,
        }
    }
}

impl Default for ProxyListenerConfig {
    fn default() -> Self {
        Self::new(false, "127.0.0.1", 7890)
    }
}

/// 校验代理监听端口范围（1..=65535）。
pub fn validate_proxy_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("代理监听端口必须在 1 到 65535 之间".to_string());
    }
    Ok(())
}

/// 校验并返回实际监听绑定地址。
pub fn parse_bind_address(allow_lan: bool, bind_address: &str) -> Result<IpAddr, String> {
    if !allow_lan {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let address = bind_address.trim();
    if address == "*" {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    address
        .parse::<IpAddr>()
        .map_err(|error| format!("监听地址无效：{error}"))
}

/// 返回代理监听地址对应的系统代理主机。
pub fn system_proxy_host(settings: &ProxyListenerConfig) -> Result<String, String> {
    let address = parse_bind_address(settings.allow_lan, &settings.bind_address)?;
    if address.is_unspecified() {
        Ok(Ipv4Addr::LOCALHOST.to_string())
    } else {
        Ok(address.to_string())
    }
}

/// 解析 IPv4/IPv6 CIDR 字符串并返回 `(ip, prefix_len)`。
pub fn parse_ip_cidr(value: &str) -> Option<(IpAddr, u8)> {
    value
        .parse::<IpNet>()
        .ok()
        .map(|net| (net.addr(), net.prefix_len()))
}
