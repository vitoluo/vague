use std::io;
use std::sync::Arc;

use shadowsocks::config::ServerConfig;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::SsProxyConfig;
use crate::ss::tcp::{TCP_PREPARATION_BUDGET, TcpConnection, connect_tcp_with_server_config};
use crate::ss::udp::{UdpAssociation, open_udp_with_server_config};
use crate::ss::{SsProxyClient, Target};

use super::{OutboundError, OutboundTarget};

/// SS2022 多用户出站：按路由目标选择对应 `user_psk` 连接本地 Clash 单一监听端口。
#[derive(Clone)]
pub struct SsOutbound(SsProxyClient);

impl SsOutbound {
    /// 基于多用户 `SsProxyConfig` 创建 SS 出站客户端。
    pub fn new(config: SsProxyConfig) -> io::Result<Self> {
        SsProxyClient::new(config).map(Self)
    }

    /// 复用已有 `SsProxyClient` 包装为出站客户端（共享停止信号与底层连接池）。
    pub fn from_client(client: SsProxyClient) -> Self {
        Self(client)
    }

    pub fn client(&self) -> &SsProxyClient {
        &self.0
    }

    pub fn config(&self) -> &SsProxyConfig {
        self.0.config()
    }

    pub fn stop(&self) {
        self.0.stop();
    }

    pub fn is_stopped(&self) -> bool {
        self.0.is_stopped()
    }

    pub fn stopped(&self) -> watch::Receiver<bool> {
        self.0.stopped()
    }

    /// 解析并缓存目标名称对应的 EIH 多用户配置；目标不存在时拒绝回退并报错。
    pub(crate) fn server_config_for_target(
        &self,
        target_name: &str,
    ) -> Result<Arc<ServerConfig>, OutboundError> {
        match self.0.server_config_for_target(target_name)? {
            Some(config) => Ok(config),
            None => {
                crate::log::error(format_args!(
                    "SS 出站找不到目标对应的多用户凭据，已拒绝连接 flow_id={} target={target_name}",
                    crate::flow_log::flow_id_label(None),
                ));
                Err(OutboundError::UnknownProxyTarget(target_name.to_owned()))
            }
        }
    }

    /// 通过指定代理目标建立 SS2022 TCP 隧道（域名原样透传）。
    pub async fn connect_tcp(
        &self,
        target_name: &str,
        target: OutboundTarget,
    ) -> Result<TcpConnection, OutboundError> {
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        self.connect_tcp_with_deadline_and_cancel(
            target_name,
            target,
            Instant::now() + TCP_PREPARATION_BUDGET,
            &mut cancel_rx,
        )
        .await
    }

    /// 在截止时间与取消信号控制下通过指定代理目标建立 SS2022 TCP 隧道。
    pub async fn connect_tcp_with_deadline_and_cancel(
        &self,
        target_name: &str,
        target: OutboundTarget,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<TcpConnection, OutboundError> {
        let server_config = self.server_config_for_target(target_name)?;
        let ss_target = to_ss_target(target)?;
        connect_tcp_with_server_config(&self.0, &server_config, ss_target, deadline, cancel)
            .await
            .map_err(OutboundError::Io)
    }

    /// 通过指定代理目标打开 SS2022 UDP 关联（发送时域名原样透传）。
    pub async fn open_udp(&self, target_name: &str) -> Result<UdpAssociation, OutboundError> {
        let server_config = self.server_config_for_target(target_name)?;
        open_udp_with_server_config(&self.0, &server_config)
            .await
            .map_err(OutboundError::Io)
    }
}

pub(crate) fn to_ss_target(target: OutboundTarget) -> io::Result<Target> {
    match target {
        OutboundTarget::Domain { host, port } => Target::domain(host, port),
        OutboundTarget::Ip(address) => Ok(Target::ip(address)),
    }
}

#[cfg(test)]
#[path = "ss_test.rs"]
mod tests;
