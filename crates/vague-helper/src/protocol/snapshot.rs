use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vague_core::routing::RoutingMode;

/// 系统代理入口的通用监听参数；不包含UI模块的系统设置状态。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyListenerSnapshot {
    pub enabled: bool,
    pub allow_lan: bool,
    pub bind_address: String,
    pub port: u16,
}

/// TUN 入口的可序列化设置，不包含设备或流量运行对象。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunRuntimeSnapshot {
    pub enabled: bool,
    pub device: String,
    pub mtu: u32,
    pub exclude_addresses: Vec<String>,
}

impl TunRuntimeSnapshot {
    /// 将未设置的设备名恢复为稳定默认值，并清理输入两端空白。
    pub fn apply_device_default(&mut self) {
        let device = self.device.trim();
        self.device = if device.is_empty() {
            "vague".to_string()
        } else {
            device.to_string()
        };
    }
}

/// 通用 Shadowsocks 上游；凭据仅存在于UI模块-网络模块 IPC 帧和双方内存中。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SsProxySnapshot {
    pub endpoint: SocketAddr,
    pub password: String,
    pub user_psks: BTreeMap<String, String>,
}

/// UI模块发给网络模块的完整通用运行输入；单帧大小由 FramedConnection 固定校验。
/// 凭据不实现 Debug，调用方不得记录或持久化此结构。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneSnapshot {
    pub system_proxy: ProxyListenerSnapshot,
    pub tun: TunRuntimeSnapshot,
    pub ss_proxy: SsProxySnapshot,
    pub clash_executable: String,
    pub routing_mode: RoutingMode,
    pub block_quic_proxy: bool,
    #[serde(default)]
    pub probe_group_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotValidationError {
    InvalidSystemProxy,
    InvalidTun,
    InvalidSsProxy,
    InvalidExecutablePath,
}

impl DataPlaneSnapshot {
    /// 校验应用配置所需的纯值字段，不触碰任何运行态资源。
    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        if self.system_proxy.enabled {
            let proxy_config = vague_core::ProxyListenerConfig::new(
                self.system_proxy.allow_lan,
                self.system_proxy.bind_address.clone(),
                self.system_proxy.port,
            );
            if self.system_proxy.port == 0
                || vague_core::inbound::http_proxy::system_proxy_host(&proxy_config).is_err()
            {
                return Err(SnapshotValidationError::InvalidSystemProxy);
            }
        }

        if self.tun.enabled
            && (!(1280..=u16::MAX as u32).contains(&self.tun.mtu)
                || self
                    .tun
                    .exclude_addresses
                    .iter()
                    .any(|address| !valid_ip_cidr(address)))
        {
            return Err(SnapshotValidationError::InvalidTun);
        }

        self.validate_ss_proxy()?;

        if !is_absolute_path(&self.clash_executable) {
            return Err(SnapshotValidationError::InvalidExecutablePath);
        }

        Ok(())
    }

    fn validate_ss_proxy(&self) -> Result<(), SnapshotValidationError> {
        if self.ss_proxy.endpoint.port() == 0
            || self.ss_proxy.endpoint.ip().is_unspecified()
            || self.ss_proxy.password.trim().is_empty()
            || self.ss_proxy.user_psks.is_empty()
            || !self.ss_proxy.user_psks.contains_key("GLOBAL")
            || self
                .ss_proxy
                .user_psks
                .iter()
                .any(|(target, psk)| target.trim().is_empty() || psk.trim().is_empty())
        {
            return Err(SnapshotValidationError::InvalidSsProxy);
        }

        if let Some(ref probe_group_name) = self.probe_group_name
            && (probe_group_name.trim().is_empty()
                || !self.ss_proxy.user_psks.contains_key(probe_group_name))
        {
            return Err(SnapshotValidationError::InvalidSsProxy);
        }
        Ok(())
    }
}

pub fn parse_ip_cidr(value: &str) -> Option<(std::net::IpAddr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    let address = address.parse::<std::net::IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= max_prefix).then_some((address, prefix))
}

fn valid_ip_cidr(value: &str) -> bool {
    parse_ip_cidr(value).is_some()
}

fn is_absolute_path(value: &str) -> bool {
    !value.is_empty() && Path::new(value).is_absolute()
}
