use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    sync::Mutex,
    time::Duration,
};

use lru::LruCache;
use tokio::{sync::mpsc, time::Instant};

use super::super::build_icmp_port_unreachable;
use super::{UdpFlowDirection, UdpFlowEvent, UdpFlowObserver, UdpFlowPath, lock};
use crate::{
    TunSessionId,
    inbound::tun::TunFlowDecision,
    outbound::{OutboundTarget, RejectOutbound, UdpRejectResponder},
    routing::RouteAction,
};

const REJECT_LIMITER_CAPACITY: usize = 2048;
const ICMP_RATE_WINDOW: Duration = Duration::from_millis(100);
const ICMP_RATE_MAX_BURST: u8 = 2;
const REJECT_LOG_WINDOW: Duration = Duration::from_secs(3);

pub(super) struct IcmpRateLimiter {
    cache: LruCache<(SocketAddr, SocketAddr), (Instant, u8)>,
}

impl IcmpRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(REJECT_LIMITER_CAPACITY).expect("非零容量")),
        }
    }

    pub(super) fn allow(&mut self, client_src: SocketAddr, server_dst: SocketAddr, now: Instant) -> bool {
        let key = (client_src, server_dst);
        if let Some((window_start, count)) = self.cache.get_mut(&key) {
            if now.saturating_duration_since(*window_start) < ICMP_RATE_WINDOW {
                if *count >= ICMP_RATE_MAX_BURST {
                    return false;
                }
                *count += 1;
                return true;
            }
            *window_start = now;
            *count = 1;
            return true;
        }
        self.cache.put(key, (now, 1));
        true
    }
}

pub(super) struct RejectLogRateLimiter {
    cache: LruCache<(IpAddr, SocketAddr), Instant>,
}

impl RejectLogRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(REJECT_LIMITER_CAPACITY).expect("非零容量")),
        }
    }

    pub(super) fn allow(&mut self, client_ip: IpAddr, server_dst: SocketAddr, now: Instant) -> bool {
        let key = (client_ip, server_dst);
        if let Some(last_logged) = self.cache.get_mut(&key) {
            if now.saturating_duration_since(*last_logged) < REJECT_LOG_WINDOW {
                return false;
            }
            *last_logged = now;
            return true;
        }
        self.cache.put(key, now);
        true
    }
}

struct TunUdpRejectResponder<'a> {
    client_src: SocketAddr,
    server_dst: SocketAddr,
    payload: &'a [u8],
    icmp_inject: Option<&'a mpsc::Sender<Vec<u8>>>,
    rate_limiter: &'a Mutex<IcmpRateLimiter>,
}

impl UdpRejectResponder for TunUdpRejectResponder<'_> {
    fn send_port_unreachable(&self) {
        let Some(sender) = self.icmp_inject else {
            return;
        };
        let allowed = lock(self.rate_limiter).allow(self.client_src, self.server_dst, Instant::now());
        if !allowed {
            return;
        }
        if let Some(packet) =
            build_icmp_port_unreachable(self.client_src, self.server_dst, self.payload)
        {
            let _ = sender.try_send(packet);
        }
    }
}

fn format_udp_target(decision: &TunFlowDecision) -> String {
    match &decision.target {
        OutboundTarget::Domain { host, port } => format!("{host}:{port}"),
        OutboundTarget::Ip(addr) => addr.to_string(),
    }
}

fn log_udp_reject(
    packet_session: TunSessionId,
    decision: &TunFlowDecision,
    limiter: &Mutex<RejectLogRateLimiter>,
) {
    let allowed = lock(limiter).allow(
        decision.original.source.ip(),
        decision.original.destination,
        Instant::now(),
    );
    if !allowed {
        return;
    }
    let target = format_udp_target(decision);
    crate::flow_log::log_route_hit(
        packet_session.get(),
        "TUN",
        "UDP",
        decision.original.source,
        &target,
        &decision.decision,
    );
}

pub(super) async fn recv_icmp_unreachable(
    rx: &mut Option<mpsc::Receiver<SocketAddr>>,
) -> Option<SocketAddr> {
    match rx.as_mut() {
        Some(channel) => channel.recv().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_rejected_udp_packet(
    decision: TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
    packet_session: TunSessionId,
    icmp_inject: Option<&mpsc::Sender<Vec<u8>>>,
    icmp_rate_limiter: &Mutex<IcmpRateLimiter>,
    reject_log_limiter: &Mutex<RejectLogRateLimiter>,
    observer: Option<&dyn UdpFlowObserver>,
) {
    // 发往本程序内置 DNS 端点的非 DNS 畸形包仅静默丢弃，不回 ICMP 且不刷拒绝日志。
    if !super::super::is_tun_dns_endpoint(decision.original.destination) {
        // 严格使用规范化后的原始地址（Fake-IP 场景锁定原始 Fake-IP），避免回包源地址错配。
        let responder = TunUdpRejectResponder {
            client_src: decision.original.source,
            server_dst: decision.original.destination,
            payload,
            icmp_inject,
            rate_limiter: icmp_rate_limiter,
        };
        let _ = RejectOutbound.reject_udp(decision.action(), &responder);
        log_udp_reject(packet_session, &decision, reject_log_limiter);
    }
    if let Some(observer) = observer {
        observer.observe(UdpFlowEvent::Packet {
            session: packet_session,
            decision,
            outbound: None,
            path,
            direction: UdpFlowDirection::ToOutbound,
            bytes: payload.len(),
        });
    }
}

pub(super) fn classify_udp_path(
    decision: &TunFlowDecision,
    destination: SocketAddr,
    payload: &[u8],
) -> UdpFlowPath {
    // 本程序内置 TUN DNS 服务端点最高优先级拦截，优先于 Global 模式、REJECT 与 QUIC 拦截。
    if super::super::is_tun_dns_endpoint(destination) {
        return if crate::dns::traffic::is_dns_datagram(payload) {
            UdpFlowPath::Dns
        } else {
            UdpFlowPath::Dropped
        };
    }
    match decision.action() {
        RouteAction::Reject => UdpFlowPath::Rejected,
        RouteAction::RejectDrop => UdpFlowPath::Dropped,
        RouteAction::Direct => {
            if crate::dns::traffic::is_dns_datagram(payload) && !decision.is_excluded_dns() {
                UdpFlowPath::Dns
            } else {
                UdpFlowPath::Direct
            }
        }
        RouteAction::Proxy(_) => {
            if crate::dns::traffic::is_dns_datagram(payload) {
                UdpFlowPath::Dns
            } else {
                UdpFlowPath::Proxy
            }
        }
    }
}

pub(super) fn receiver_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(io::ErrorKind::Interrupted, "TUN UDP 接收端已关闭")
    } else {
        error
    }
}

#[cfg(test)]
#[path = "reject_test.rs"]
mod tests;
