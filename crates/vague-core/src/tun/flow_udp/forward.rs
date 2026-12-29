use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{Id, JoinSet},
    time::{Instant, MissedTickBehavior, interval_at},
};

use super::super::udp::{UdpDatagram, UdpReceiver};
pub(super) use super::dispatch::{
    PreparedUdpForward, dispatch_datagram, forward_dns_packet,
};
#[cfg(test)]
pub(super) use super::dispatch::{build_keys, prepare_fake_direct_keys_for_test};
use super::logical::UdpFlows;
use super::reject::{
    IcmpRateLimiter, RejectLogRateLimiter, classify_udp_path, handle_rejected_udp_packet,
    receiver_error, recv_icmp_unreachable,
};
use super::{
    UdpFlowObserver, UdpFlowOperations, UdpFlowPath, UdpFlowSender, UdpLimits, lock,
};
use crate::{
    TunSessionContext,
    inbound::tun::{TUN_FLOW_BUDGET, TunFlowDecision},
    routing::process_exclusion::{FlowEndpoints, FlowProtocol},
};

const UDP_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const UDP_LIVENESS_GRACE: Duration = Duration::from_secs(2);

struct ForwarderLoopState {
    flows: Arc<Mutex<UdpFlows>>,
    operations: Arc<dyn UdpFlowOperations>,
    sender: Arc<dyn UdpFlowSender>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    icmp_rate_limiter: Arc<Mutex<IcmpRateLimiter>>,
    reject_log_limiter: Arc<Mutex<RejectLogRateLimiter>>,
    forward_tasks: JoinSet<()>,
    task_flows: HashMap<Id, u64>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP 转发路径需显式传递关联表、操作接口、会话、决策、路径与观测上下文"
)]
pub(super) async fn run_udp_forwarder_with(
    mut receiver: UdpReceiver,
    sender: Arc<dyn UdpFlowSender>,
    operations: Arc<dyn UdpFlowOperations>,
    mut ss_revisions: watch::Receiver<u64>,
    mut session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    mut icmp_unreachable: Option<mpsc::Receiver<SocketAddr>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    limits: UdpLimits,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let flows = Arc::new(Mutex::new(UdpFlows::new(
        Arc::clone(&sender),
        Arc::clone(&operations),
        session.clone(),
        observer.clone(),
        limits,
    )));
    let mut state = ForwarderLoopState {
        flows: Arc::clone(&flows),
        operations,
        sender,
        observer,
        icmp_inject,
        icmp_rate_limiter: Arc::new(Mutex::new(IcmpRateLimiter::new())),
        reject_log_limiter: Arc::new(Mutex::new(RejectLogRateLimiter::new())),
        forward_tasks: JoinSet::new(),
        task_flows: HashMap::new(),
    };
    let mut idle_sweep = interval_at(Instant::now() + UDP_IDLE_SWEEP_INTERVAL, UDP_IDLE_SWEEP_INTERVAL);
    idle_sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let _ = started.send(());
    let mut ss_revisions_open = true;
    let result = loop {
        drain_finished_tasks(&mut state.forward_tasks, &mut state.task_flows);
        tokio::select! {
            biased;
            _ = session.stopped() => break Ok(()),
            changed = ss_revisions.changed(), if ss_revisions_open => {
                handle_ss_revision_event(changed.is_err(), &mut ss_revisions_open, &mut ss_revisions, &state.flows);
            }
            icmp = recv_icmp_unreachable(&mut icmp_unreachable), if icmp_unreachable.is_some() => {
                handle_icmp_event(icmp, &mut icmp_unreachable, &state.flows);
            }
            _ = idle_sweep.tick() => {
                if !sweep_idle_and_liveness(&state.flows, state.operations.as_ref(), &mut session).await {
                    break Ok(());
                }
            }
            datagram = receiver.recv_from() => match datagram {
                Ok(datagram) => state.spawn_datagram_task(datagram, &session),
                Err(error) => break Err(receiver_error(error)),
            },
        }
    };
    state.forward_tasks.abort_all();
    let cleanup = lock(&flows).stop();
    cleanup.finish();
    result
}

fn drain_finished_tasks(
    forward_tasks: &mut JoinSet<()>,
    task_flows: &mut HashMap<Id, u64>,
) {
    while let Some(joined) = forward_tasks.try_join_next_with_id() {
        match joined {
            Ok((task_id, _)) => {
                task_flows.remove(&task_id);
            }
            Err(error) => {
                let flow_id = task_flows.remove(&error.id());
                let fid_label = crate::flow_log::flow_id_label(flow_id);
                if !error.is_cancelled() {
                    crate::log::error(format_args!(
                        "TUN UDP数据报处理任务异常结束 flow_id={fid_label}：{error}",
                    ));
                }
            }
        }
    }
}

fn handle_ss_revision_event(
    closed: bool,
    open: &mut bool,
    ss_revisions: &mut watch::Receiver<u64>,
    flows: &Arc<Mutex<UdpFlows>>,
) {
    if closed {
        *open = false;
        return;
    }
    let _ = *ss_revisions.borrow_and_update();
    let cleanup = lock(flows).invalidate_proxy_associations();
    cleanup.finish();
}

fn handle_icmp_event(
    icmp: Option<SocketAddr>,
    channel: &mut Option<mpsc::Receiver<SocketAddr>>,
    flows: &Arc<Mutex<UdpFlows>>,
) {
    match icmp {
        Some(endpoint) => {
            let cleanup = lock(flows).close_by_source_endpoint(endpoint);
            cleanup.finish();
        }
        None => *channel = None,
    }
}

async fn sweep_idle_and_liveness(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &mut TunSessionContext,
) -> bool {
    let sweep_now = Instant::now();
    let cleanup = lock(flows).reap_idle_at(sweep_now);
    cleanup.finish();
    if !lock(flows).has_liveness_candidate(sweep_now, UDP_LIVENESS_GRACE) {
        return true;
    }
    let endpoints_result = tokio::select! {
        biased;
        _ = session.stopped() => return false,
        res = operations.list_local_udp_endpoints() => res,
    };
    if let Ok(endpoints) = endpoints_result {
        let cleanup = lock(flows).reap_missing_local_sockets(&endpoints, Instant::now(), UDP_LIVENESS_GRACE);
        cleanup.finish();
    }
    true
}

impl ForwarderLoopState {
    fn spawn_datagram_task(&mut self, datagram: UdpDatagram, session: &TunSessionContext) {
        let (payload, source, destination) = datagram.into_parts();
        let flows = Arc::clone(&self.flows);
        let ops = Arc::clone(&self.operations);
        let mut stopped = session.clone();
        let flow_id = crate::flow_log::next_flow_id();
        let sender = Arc::clone(&self.sender);
        let observer = self.observer.clone();
        let icmp_inject = self.icmp_inject.clone();
        let icmp_limiter = Arc::clone(&self.icmp_rate_limiter);
        let log_limiter = Arc::clone(&self.reject_log_limiter);

        let task_id = self.forward_tasks.spawn(crate::flow_log::scope_flow_id(
            flow_id,
            async move {
                process_datagram_task(
                    flows, ops, sender, observer, icmp_inject, icmp_limiter, log_limiter,
                    &mut stopped, flow_id, source, destination, payload,
                )
                .await;
            },
        ));
        self.task_flows.insert(task_id.id(), flow_id);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP 转发路径需显式传递关联表、操作接口、会话、决策、路径与观测上下文"
)]
async fn process_datagram_task(
    flows: Arc<Mutex<UdpFlows>>,
    ops: Arc<dyn UdpFlowOperations>,
    sender: Arc<dyn UdpFlowSender>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    icmp_limiter: Arc<Mutex<IcmpRateLimiter>>,
    log_limiter: Arc<Mutex<RejectLogRateLimiter>>,
    stopped: &mut TunSessionContext,
    flow_id: u64,
    source: SocketAddr,
    destination: SocketAddr,
    payload: Vec<u8>,
) {
    let endpoints = FlowEndpoints { protocol: FlowProtocol::Udp, source, destination };
    let deadline = Instant::now() + TUN_FLOW_BUDGET;
    let decision = tokio::select! {
        biased;
        _ = stopped.stopped() => return,
        res = ops.resolve(endpoints, &payload, deadline) => match res {
            Ok(d) => d,
            Err(error) => {
                crate::log::error(format_args!(
                    "TUN UDP策略解析失败 flow_id={flow_id} source={source} destination={destination}：{error}",
                ));
                return;
            }
        }
    };
    let pools = ops.fake_ip_pools();
    let path = classify_udp_path(&decision, decision.original.destination, &payload, &pools);
    match path {
        UdpFlowPath::Rejected | UdpFlowPath::Dropped => handle_rejected_udp_packet(
            decision, path, &payload, flow_id, icmp_inject.as_ref(),
            icmp_limiter.as_ref(), log_limiter.as_ref(), observer.as_deref(), &pools,
        ),
        UdpFlowPath::Dns => run_udp_dns_task(
            ops.as_ref(), sender.as_ref(), observer.as_deref(), stopped,
            flow_id, &decision, &payload, source, destination,
        ).await,
        UdpFlowPath::Direct | UdpFlowPath::Proxy => {
            if let Err(error) = dispatch_datagram(&flows, ops.as_ref(), stopped, flow_id, &decision, path, &payload).await {
                let target = crate::flow_log::format_outbound_target(&decision.target);
                crate::flow_log::log_io_error(
                    Some(flow_id),
                    "TUN UDP转发",
                    &target,
                    &error,
                    stopped.is_stopping(),
                );
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP 转发路径需显式传递关联表、操作接口、会话、决策、路径与观测上下文"
)]
async fn run_udp_dns_task(
    ops: &dyn UdpFlowOperations,
    sender: &dyn UdpFlowSender,
    observer: Option<&dyn UdpFlowObserver>,
    stopped: &mut TunSessionContext,
    flow_id: u64,
    decision: &TunFlowDecision,
    payload: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) {
    let response = tokio::select! {
        biased;
        _ = stopped.stopped() => return,
        res = forward_dns_packet(ops, sender, observer, flow_id, decision, payload, source, destination) => res,
    };
    if let Err(error) = response {
        crate::flow_log::log_io_error(
            Some(flow_id),
            "TUN UDP DNS处理",
            &destination.to_string(),
            &error,
            stopped.is_stopping(),
        );
    }
}
