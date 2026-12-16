use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};

use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{Id, JoinHandle, JoinSet},
};

use crate::{
    pipeline::CorePipeline,
    tun_flow::{SsProxyConfig, TunSessionContext},
};

use super::{
    TcpStack, UdpStack,
    flow_tcp::forward_tcp_with_pipeline,
    flow_udp::{UdpFlowObserver, run_udp_forwarder},
};

#[derive(Clone)]
struct TunCoreInput {
    ss_proxy: Option<SsProxyConfig>,
    revision: u64,
}

/// 外部核心的通用 SS 输入控制；不包含进程标识或核心代次。
#[derive(Clone)]
pub struct TunCoreFlowControl {
    input: watch::Sender<TunCoreInput>,
    ready: watch::Sender<bool>,
    input_applied: watch::Sender<u64>,
}

impl TunCoreFlowControl {
    pub fn new(ss_proxy: SsProxyConfig) -> Self {
        let (input, _) = watch::channel(TunCoreInput {
            ss_proxy: Some(ss_proxy),
            revision: 0,
        });
        let (ready, _) = watch::channel(false);
        let (input_applied, _) = watch::channel(0);
        Self {
            input,
            ready,
            input_applied,
        }
    }

    /// 通知运行时阻断新普通 SS 流并关闭当前 SS scope。
    pub fn mark_unavailable(&self) -> u64 {
        let mut input = self.input.borrow().clone();
        if input.ss_proxy.is_some() {
            input.ss_proxy = None;
            input.revision = input.revision.wrapping_add(1);
            self.input.send_replace(input.clone());
        }
        input.revision
    }

    /// 等待 TUN 服务强制停止该不可用事件之前的普通 SS scope。
    pub async fn wait_unavailable(&self, revision: u64) -> io::Result<()> {
        if !*self.ready.borrow() {
            return Ok(());
        }
        self.wait_applied(revision).await
    }

    /// 等待 TUN 流量服务应用指定的 SS 输入版本。
    pub async fn wait_applied(&self, revision: u64) -> io::Result<()> {
        let mut applied = self.input_applied.subscribe();
        while *applied.borrow() < revision {
            applied
                .changed()
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUN 核心输入服务已退出"))?;
        }
        Ok(())
    }

    fn signal_input_applied(&self, revision: u64) {
        self.input_applied.send_if_modified(|applied| {
            if *applied >= revision {
                false
            } else {
                *applied = revision;
                true
            }
        });
    }

    /// 发布当前通用 SS 输入，后续新流使用该快照。
    pub fn publish(&self, ss_proxy: SsProxyConfig) -> u64 {
        let mut input = self.input.borrow().clone();
        input.ss_proxy = Some(ss_proxy);
        input.revision = input.revision.wrapping_add(1);
        let revision = input.revision;
        self.input.send_replace(input);
        revision
    }

    /// 等待 TUN TCP 接入和 UDP 转发器完成初始化。
    pub async fn wait_ready(&self) -> io::Result<()> {
        let mut ready = self.ready.subscribe();
        while !*ready.borrow() {
            ready
                .changed()
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUN流量服务已退出"))?;
        }
        Ok(())
    }

    fn subscribe(&self) -> watch::Receiver<TunCoreInput> {
        self.input.subscribe()
    }

    fn signal_ready(&self) {
        self.ready.send_if_modified(|ready| {
            if *ready {
                false
            } else {
                *ready = true;
                true
            }
        });
    }
}

fn apply_core_input(pipeline: &CorePipeline, input: &TunCoreInput) -> io::Result<()> {
    match &input.ss_proxy {
        Some(config) => {
            let _ = pipeline.update_ss_proxy(config.clone())?;
        }
        None => {
            pipeline.mark_core_unavailable();
        }
    }
    Ok(())
}

/// 运行 TUN 流量服务，复用共享 `CorePipeline` 并在外部核心故障或恢复时更新 SS 状态。
pub async fn run_tun_flows_with_core_control(
    tcp_stack: TcpStack,
    udp_stack: UdpStack,
    pipeline: CorePipeline,
    external_session: TunSessionContext,
    core_control: TunCoreFlowControl,
    udp_observer: Option<Arc<dyn UdpFlowObserver>>,
) -> io::Result<()> {
    run_tun_flows_with_core_control_and_icmp(
        tcp_stack,
        udp_stack,
        pipeline,
        external_session,
        core_control,
        udp_observer,
        None,
        None,
    )
    .await
}

/// 运行 TUN 流量服务，并接收入向 ICMP 端口清理与出向 ICMP 反向注入通道。
#[allow(clippy::too_many_arguments)]
pub async fn run_tun_flows_with_core_control_and_icmp(
    mut tcp_stack: TcpStack,
    udp_stack: UdpStack,
    pipeline: CorePipeline,
    mut external_session: TunSessionContext,
    core_control: TunCoreFlowControl,
    udp_observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_unreachable: Option<mpsc::Receiver<SocketAddr>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
) -> io::Result<()> {
    let mut core_inputs = core_control.subscribe();
    let mut current_input = core_inputs.borrow_and_update().clone();
    apply_core_input(&pipeline, &current_input)?;

    let (ss_revision_tx, ss_revision_rx) = watch::channel(current_input.revision);
    let (stop_sender, stop_receiver) = watch::channel(false);
    let accepting_session = external_session.clone();
    let session = TunSessionContext::new(external_session.id(), stop_receiver);

    let (udp_receiver, udp_sender) = udp_stack.split();
    let (udp_started_sender, udp_started_receiver) = oneshot::channel();
    let udp_pipeline = pipeline.clone();
    let udp_session = session.clone();
    let mut udp_task = tokio::spawn(async move {
        run_udp_forwarder(
            udp_receiver,
            udp_sender,
            udp_pipeline,
            ss_revision_rx,
            udp_session,
            udp_observer,
            icmp_unreachable,
            icmp_inject,
            udp_started_sender,
        )
        .await
    });
    let udp_started = udp_started_receiver.await.is_ok();
    if udp_started {
        core_control.signal_input_applied(current_input.revision);
    }

    let mut tcp_tasks = JoinSet::new();
    let mut tcp_task_sessions = HashMap::<Id, crate::tun_flow::TunSessionId>::new();
    let mut service_error = if udp_started {
        None
    } else {
        Some(io::Error::other("TUN UDP转发器未完成初始化"))
    };
    let mut udp_finished = false;
    let mut core_input_open = true;

    if udp_started {
        core_control.signal_ready();
        loop {
            tokio::select! {
                biased;
                _ = external_session.stopped() => break,
                changed = core_inputs.changed(), if core_input_open => {
                    if changed.is_err() {
                        core_input_open = false;
                        current_input.ss_proxy = None;
                        current_input.revision = current_input.revision.wrapping_add(1);
                    } else {
                        current_input = core_inputs.borrow_and_update().clone();
                    }

                    if let Err(error) = apply_core_input(&pipeline, &current_input) {
                        crate::log::error(format_args!("更新TUN普通核心输入失败，未确认该版本已应用：{error}"));
                        service_error = Some(error);
                        break;
                    }
                    ss_revision_tx.send_replace(current_input.revision);
                    core_control.signal_input_applied(current_input.revision);
                }
                result = &mut udp_task, if !udp_finished => {
                    udp_finished = true;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => service_error = Some(error),
                        Err(_) => {
                            service_error = Some(io::Error::other("TUN UDP处理任务异常结束"));
                        }
                    }
                    break;
                }
                joined = tcp_tasks.join_next_with_id(), if !tcp_tasks.is_empty() => {
                    if let Some(joined) = joined {
                        match joined {
                            Ok((task_id, _)) => {
                                tcp_task_sessions.remove(&task_id);
                            }
                            Err(error) => {
                                let flow_session = tcp_task_sessions
                                    .remove(&error.id())
                                    .unwrap_or_else(|| session.id());
                                if !error.is_cancelled() {
                                    crate::log::error(format_args!(
                                        "TUN TCP处理任务异常结束 session={}：{error}",
                                        flow_session,
                                    ));
                                    if service_error.is_none() {
                                        service_error = Some(io::Error::other(format!(
                                            "TUN TCP处理任务异常结束 session={}：{error}",
                                            flow_session,
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
                accepted = tcp_stack.accept() => {
                    match accepted {
                        Ok(stream) => {
                            let flow_session = session.new_flow();
                            core_control.signal_ready();
                            if !accepts_new_flows(&accepting_session) {
                                break;
                            }
                            let flow_pipeline = pipeline.clone();
                            let flow_session_id = flow_session.id();
                            let task_id = tcp_tasks.spawn(crate::flow_log::scope_flow_id(
                                flow_session_id.get(),
                                async move {
                                    let _ = forward_tcp_with_pipeline(
                                        stream,
                                        flow_session,
                                        &flow_pipeline,
                                    )
                                    .await;
                                },
                            ));
                            tcp_task_sessions.insert(task_id.id(), flow_session_id);
                        }
                        Err(error) => {
                            crate::log::error(format_args!(
                                "TUN TCP接入失败 tun_runtime={} error_kind={:?}：{error}",
                                session.id(),
                                error.kind(),
                            ));
                            service_error = Some(error);
                            break;
                        }
                    }
                }
            }
        }
    }

    stop_flows(
        &stop_sender,
        &pipeline,
        udp_task,
        udp_finished,
        &mut tcp_tasks,
        service_error,
    )
}

fn stop_flows(
    stop_sender: &watch::Sender<bool>,
    pipeline: &CorePipeline,
    udp_task: JoinHandle<io::Result<()>>,
    udp_finished: bool,
    tcp_tasks: &mut JoinSet<()>,
    service_error: Option<io::Error>,
) -> io::Result<()> {
    // 仅通知本 TUN 服务停止信号，不强行全局停止共享 CorePipeline；
    // 若由 core_unavailable 驱动停机，SS 停止已由 mark_core_unavailable 处理。
    let _ = pipeline;
    stop_sender.send_replace(true);
    if !udp_finished {
        drop(udp_task);
    }
    tcp_tasks.abort_all();

    service_error.map_or(Ok(()), Err)
}

fn accepts_new_flows(session: &TunSessionContext) -> bool {
    !session.is_stopping()
}

#[cfg(test)]
#[path = "flow_runtime_test.rs"]
mod tests;
