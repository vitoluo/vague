use std::io;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::routing::RouteAction;

use super::OutboundError;

/// 拒绝出站的明确语义区分：明确拒绝 vs 静默丢弃。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectOutcome {
    Rejected,
    Dropped,
}

/// 入站层向拒绝出站暴露的 UDP 反向拒绝原语（例如向 TUN 注入 ICMP Port Unreachable）。
pub trait UdpRejectResponder {
    /// 触发一次 UDP 端口不可达反向回包（实现方负责限流与非阻塞发送）。
    fn send_port_unreachable(&self);
}

/// 拒绝出站处理器：区分 `REJECT`（明确关闭/拒绝）与 `REJECT-DROP`（静默丢弃）。
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectOutbound;

impl RejectOutbound {
    /// 根据路由动作返回对应拒绝处置结果；非拒绝动作返回 `None`。
    pub fn classify(&self, action: &RouteAction) -> Option<RejectOutcome> {
        match action {
            RouteAction::Reject => Some(RejectOutcome::Rejected),
            RouteAction::RejectDrop => Some(RejectOutcome::Dropped),
            RouteAction::Direct | RouteAction::Proxy(_) => None,
        }
    }

    /// 将拒绝类路由动作映射为统一出站错误；非拒绝动作返回 `None`。
    pub fn into_error(&self, action: &RouteAction) -> Option<OutboundError> {
        self.classify(action).map(|outcome| match outcome {
            RejectOutcome::Rejected => OutboundError::Rejected,
            RejectOutcome::Dropped => OutboundError::Dropped,
        })
    }

    /// 对入站 TCP 流执行拒绝处置：`REJECT` 明确关闭写端，`REJECT-DROP` 不回包直接静默丢弃。
    pub async fn reject_tcp<S>(
        &self,
        action: &RouteAction,
        stream: &mut S,
    ) -> io::Result<RejectOutcome>
    where
        S: AsyncWrite + Unpin,
    {
        match action {
            RouteAction::Reject => {
                let _ = stream.shutdown().await;
                Ok(RejectOutcome::Rejected)
            }
            RouteAction::RejectDrop => Ok(RejectOutcome::Dropped),
            RouteAction::Direct | RouteAction::Proxy(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "非拒绝类路由动作不能交给 RejectOutbound 处理",
            )),
        }
    }

    /// 对入站 UDP 数据报执行拒绝处置：`REJECT` 触发反向拒绝响应，`REJECT-DROP` 静默丢弃不回包。
    pub fn reject_udp<R: UdpRejectResponder>(
        &self,
        action: &RouteAction,
        responder: &R,
    ) -> io::Result<RejectOutcome> {
        match action {
            RouteAction::Reject => {
                responder.send_port_unreachable();
                Ok(RejectOutcome::Rejected)
            }
            RouteAction::RejectDrop => Ok(RejectOutcome::Dropped),
            RouteAction::Direct | RouteAction::Proxy(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "非拒绝类路由动作不能交给 RejectOutbound 处理",
            )),
        }
    }
}

#[cfg(test)]
#[path = "reject_test.rs"]
mod tests;
