use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak, atomic::Ordering},
};

use tokio::time::{Instant, timeout_at};

use super::logical::{LogicalUdpFlow, PhysicalAssociation, UdpFlows};
use super::quic_probe::report_proxy_quic_open_failure;
use super::{
    LogicalKey, LogicalTargetKey, PhysicalKey, UdpFlowDirection, UdpFlowEvent, UdpFlowObserver,
    UdpFlowOperations, UdpFlowPath, UdpFlowSender, UdpOutboundKey, closed_error, lock,
    timeout_error,
};
use crate::{
    TunSessionContext,
    inbound::tun::TunFlowDecision,
    outbound::{OutboundTarget, OutboundUdpSession},
    routing::RouteAction,
};

pub(super) async fn dispatch_datagram(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &TunSessionContext,
    flow_id: u64,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
) -> io::Result<()> {
    if let Some(fake_ip) = decision.fake_ip
        && let Some(domain) = decision.fake_domain()
    {
        operations.check_fake_mapping(fake_ip, domain)?;
    }
    let now = Instant::now();
    let (physical_key, logical_key, resolved_candidates) =
        if path == UdpFlowPath::Direct && let Some(domain) = decision.fake_domain() {
            prepare_fake_direct_keys(flows, operations, flow_id, decision, domain, now).await?
        } else {
            let (physical_key, logical_key) = build_keys(operations, decision, path)?;
            let resolved_candidates =
                resolve_fake_candidates(flows, operations, flow_id, decision, &logical_key, now)
                    .await;
            (physical_key, logical_key, resolved_candidates)
        };
    let prepared_session =
        open_physical_if_needed(flows, operations, session, decision, path, payload, &physical_key, now)
            .await?;
    let (prepared, cleanup) = lock(flows).prepare_forward(
        flows, decision, path, physical_key, logical_key, prepared_session, resolved_candidates, now,
    )?;
    // 先在锁外清理淘汰/失活的连接守卫与物理关联，防止锁顺序反转死锁。
    cleanup.finish();
    if prepared.is_new_logical {
        if let Some(fake_ip) = decision.fake_ip
            && let OutboundTarget::Domain { host, port } = &decision.target
        {
            crate::flow_log::log_fake_ip_restore(flow_id, "UDP", fake_ip, host, *port);
        }
        let target = crate::flow_log::format_outbound_target(&decision.target);
        crate::flow_log::log_route_hit(
            flow_id,
            "TUN",
            "UDP",
            decision.original.source,
            &target,
            &decision.decision,
        );
    }
    prepared.send(decision, payload).await
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP 转发路径需显式传递关联表、操作接口、会话、决策、路径与观测上下文"
)]
async fn open_physical_if_needed(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &TunSessionContext,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
    physical_key: &PhysicalKey,
    now: Instant,
) -> io::Result<Option<OutboundUdpSession>> {
    if lock(flows).has_active_physical(physical_key, now) {
        return Ok(None);
    }
    match timeout_at(decision.deadline, operations.open_udp(decision.action())).await {
        Ok(Ok(opened)) => Ok(Some(opened)),
        Ok(Err(err)) => {
            report_proxy_quic_open_failure(operations, session, decision, path, payload, Some(&err));
            Err(err.into_io_error())
        }
        Err(_) => {
            report_proxy_quic_open_failure(operations, session, decision, path, payload, None);
            Err(timeout_error("UDP出站关联准备超时"))
        }
    }
}

async fn resolve_fake_candidates(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    flow_id: u64,
    decision: &TunFlowDecision,
    logical_key: &LogicalKey,
    now: Instant,
) -> Vec<IpAddr> {
    if decision.fake_ip.is_none() || !decision.decision.resolved_ips.is_empty() {
        return decision.decision.resolved_ips.clone();
    }
    let Some(domain) = decision.fake_domain() else {
        return Vec::new();
    };
    if lock(flows).has_active_logical(logical_key, now) {
        return Vec::new();
    }
    operations
        .resolve_fake_ips(domain, decision.deadline, flow_id)
        .await
}

async fn prepare_fake_direct_keys(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    flow_id: u64,
    decision: &TunFlowDecision,
    domain: &str,
    now: Instant,
) -> io::Result<(PhysicalKey, LogicalKey, Vec<IpAddr>)> {
    let source = decision.original.source;
    let fake_ip = decision
        .fake_ip
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Fake-IP 域名流缺少 fake_ip"))?;
    let target = LogicalTargetKey::FakeDomain {
        fake_ip,
        domain: domain.to_owned(),
        port: decision.original.destination.port(),
    };
    if let Some((physical_key, logical_key, cached_candidates)) =
        lock(flows).lookup_active_fake_direct_keys(source, &target, now)
    {
        return Ok((physical_key, logical_key, cached_candidates));
    }
    let resolved_candidates = if decision.decision.resolved_ips.is_empty() {
        operations
            .resolve_fake_ips(domain, decision.deadline, flow_id)
            .await
    } else {
        decision.decision.resolved_ips.clone()
    };
    // 用解析后的首选真实目标 IP 决定直连 socket 地址族与出接口，避免 Fake-IPv6 回退 IPv4 时撞键。
    let lookup_ip = resolved_candidates
        .first()
        .copied()
        .unwrap_or(decision.original.destination.ip());
    let outbound = UdpOutboundKey::Direct {
        ipv4: lookup_ip.is_ipv4(),
        interface_index: operations.direct_interface_index(decision, Some(lookup_ip)),
    };
    Ok((
        PhysicalKey { source, outbound: outbound.clone() },
        LogicalKey { source, target, outbound },
        resolved_candidates,
    ))
}

#[cfg(test)]
pub(super) async fn prepare_fake_direct_keys_for_test(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    flow_id: u64,
    decision: &TunFlowDecision,
    domain: &str,
    now: Instant,
) -> io::Result<(PhysicalKey, LogicalKey, Vec<IpAddr>)> {
    prepare_fake_direct_keys(flows, operations, flow_id, decision, domain, now).await
}

pub(super) fn build_keys(
    operations: &dyn UdpFlowOperations,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
) -> io::Result<(PhysicalKey, LogicalKey)> {
    let source = decision.original.source;
    let outbound = match path {
        UdpFlowPath::Direct => UdpOutboundKey::Direct {
            ipv4: decision.original.destination.is_ipv4(),
            interface_index: operations.direct_interface_index(decision, None),
        },
        UdpFlowPath::Proxy => {
            let RouteAction::Proxy(target_name) = decision.action() else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "代理路径缺少目标策略名"));
            };
            UdpOutboundKey::Proxy {
                target_name: target_name.clone(),
                endpoint: operations.proxy_endpoint()?,
            }
        }
        UdpFlowPath::Dns | UdpFlowPath::Rejected | UdpFlowPath::Dropped => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS或拒绝流量不建立UDP传输关联"));
        }
    };
    let target = match (decision.fake_ip, &decision.target) {
        (Some(fake_ip), OutboundTarget::Domain { host, port }) => {
            LogicalTargetKey::FakeDomain { fake_ip, domain: host.clone(), port: *port }
        }
        _ => LogicalTargetKey::Ip(decision.original.destination),
    };
    Ok((
        PhysicalKey { source, outbound: outbound.clone() },
        LogicalKey { source, target, outbound },
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP 转发路径需显式传递关联表、操作接口、会话、决策、路径与观测上下文"
)]
pub(super) async fn forward_dns_packet(
    operations: &dyn UdpFlowOperations,
    sender: &dyn UdpFlowSender,
    observer: Option<&dyn UdpFlowObserver>,
    flow_id: u64,
    decision: &TunFlowDecision,
    payload: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> io::Result<()> {
    let response_wire = operations.dns_query_wire(payload, flow_id, decision.is_excluded_dns()).await?;
    sender.send_to(destination, source, &response_wire).await?;
    if let Some(observer) = observer {
        for (dir, bytes) in [
            (UdpFlowDirection::ToDns, payload.len()),
            (UdpFlowDirection::ToClient, response_wire.len()),
        ] {
            observer.observe(UdpFlowEvent::Packet {
                flow_id, decision: decision.clone(), outbound: None,
                path: UdpFlowPath::Dns, direction: dir, bytes,
            });
        }
    }
    Ok(())
}

pub(super) struct PreparedUdpForward {
    pub(super) path: UdpFlowPath,
    pub(super) logical_key: LogicalKey,
    pub(super) flows_weak: Weak<Mutex<UdpFlows>>,
    pub(super) session: TunSessionContext,
    pub(super) logical: Arc<LogicalUdpFlow>,
    pub(super) is_new_logical: bool,
    pub(super) physical: Arc<PhysicalAssociation>,
    pub(super) operations: Arc<dyn UdpFlowOperations>,
    pub(super) resolved_candidates: Vec<IpAddr>,
    pub(super) observer: Option<Arc<dyn UdpFlowObserver>>,
}

impl PreparedUdpForward {
    async fn send(
        self,
        decision: &TunFlowDecision,
        payload: &[u8],
    ) -> io::Result<()> {
        if self.logical.closed.load(Ordering::Acquire) || self.physical.is_stopped() {
            return Err(closed_error());
        }
        let marked_in_flight = self.begin_quic_probe_send(decision, payload);
        let marked_proxy_verify = self.begin_proxy_quic_verify(decision, payload);
        let ips_for_send = if self.resolved_candidates.is_empty() {
            &decision.decision.resolved_ips
        } else {
            &self.resolved_candidates
        };
        let send_res = self
            .physical
            .session
            .send(decision.target.clone(), ips_for_send, decision.ip_family_hint(), payload)
            .await;
        match send_res {
            Ok(sent) if sent == payload.len() => {
                self.record_uplink_success(decision, payload.len(), marked_in_flight, marked_proxy_verify);
                Ok(())
            }
            Ok(_) => {
                if marked_in_flight { self.logical.rollback_quic_initial_in_flight(); }
                self.rollback_proxy_quic_send(decision, marked_proxy_verify, None);
                Err(io::Error::new(io::ErrorKind::WriteZero, "UDP数据报发送长度不完整"))
            }
            Err(error) => {
                if marked_in_flight { self.logical.rollback_quic_initial_in_flight(); }
                self.rollback_proxy_quic_send(decision, marked_proxy_verify, Some(&error));
                Err(error.into_io_error())
            }
        }
    }

    fn record_uplink_success(
        &self,
        decision: &TunFlowDecision,
        len: usize,
        marked_in_flight: bool,
        marked_proxy_verify: bool,
    ) {
        self.logical.touch_uplink(Instant::now());
        if let Some(counter) = &self.logical.counter {
            counter.add_upload(len as u64);
        }
        self.physical.outbound_bytes.fetch_add(len as u64, Ordering::Relaxed);
        self.finish_quic_probe_send(marked_in_flight);
        self.finish_proxy_quic_verify(decision, marked_proxy_verify);
        // 直连 UDP 采用延迟绑定，首次发送成功后再唤醒接收循环读取回包。
        self.physical.mark_recv_ready();
        if let Some(observer) = &self.observer {
            observer.observe(UdpFlowEvent::Packet {
                flow_id: self.physical.flow_id,
                decision: decision.clone(),
                outbound: Some(self.physical.key.outbound.clone()),
                path: self.path,
                direction: UdpFlowDirection::ToOutbound,
                bytes: len,
            });
        }
    }
}
