use std::collections::{HashMap, VecDeque};
use std::io;
use std::time::Duration;

use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::sync::{broadcast, watch};
use tokio::task::{Id as TaskId, JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use vague_core::pipeline::CorePipeline;
use vague_core::routing::ReloadTarget;
use vague_ipc::server::{Listener, ServerFrameReader, ServerOutbound, SessionStop};
use vague_ipc::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, IpcFrame, TrackerSnapshot,
    encode_rules_chunks,
};

use super::control::truncate_log_message;
use super::reload_coord::{ReloadTaskError, coordinate_proxy_config_reload};
use super::ServerLogLine;
use super::types::{
    DataPlaneControl, ModuleFailure, ModuleTask, ReloadKind, reload_kind_meta,
};

const MAX_IPC_LOG_BYTES: usize = 8192;

fn sample_process_rss(system: &mut System, pid: Pid) -> u64 {
    system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    system.process(pid).map_or(0, sysinfo::Process::memory)
}

fn handle_telemetry_log(
    result: Result<ServerLogLine, broadcast::error::RecvError>,
    outbound: &ServerOutbound,
    log_open: &mut bool,
) {
    match result {
        Ok(line) => outbound.push_log(
            line.time,
            line.level,
            truncate_log_message(&line.message, MAX_IPC_LOG_BYTES),
        ),
        Err(broadcast::error::RecvError::Lagged(dropped)) => outbound.push_log(
            vague_common::log::shanghai_timestamp(),
            "WARN".to_owned(),
            format!("网络模块日志广播通道溢出，已丢失 {dropped} 条日志"),
        ),
        Err(broadcast::error::RecvError::Closed) => *log_open = false,
    }
}

struct ControlLoopState {
    pending_core_unavailable: Option<(u64, u64)>,
    pending_messages: VecDeque<IpcFrame>,
    pipeline_rx: watch::Receiver<Option<CorePipeline>>,
    tracker_rx: Option<watch::Receiver<TrackerSnapshot>>,
    reload_tasks: JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: HashMap<TaskId, (u64, ReloadKind)>,
}

async fn handle_incoming_read(
    message: Result<Option<IpcFrame>, vague_ipc::IpcError>,
    data_plane: &DataPlaneControl,
    state_receiver: &mut watch::Receiver<DataPlaneState>,
    outbound: &ServerOutbound,
    state: &mut ControlLoopState,
) -> Option<SessionStop> {
    match message {
        Ok(Some(frame)) if matches!(frame.message, ControlMessage::Shutdown) => {
            Some(SessionStop::Shutdown(frame.header.stream_id))
        }
        Ok(Some(frame))
            if state.pending_core_unavailable.is_some()
                && matches!(
                    frame.message,
                    ControlMessage::CoreUnavailable
                        | ControlMessage::ApplySnapshot { .. }
                        | ControlMessage::ReloadProxyConfig
                ) =>
        {
            state.pending_messages.push_back(frame);
            None
        }
        Ok(Some(frame)) => {
            dispatch_control_frame(
                data_plane,
                state_receiver,
                outbound,
                &mut state.pending_core_unavailable,
                &mut state.reload_tasks,
                &mut state.reload_streams,
                frame,
            )
            .await
        }
        Ok(None) | Err(vague_ipc::IpcError::PeerDisconnected) => Some(SessionStop::Eof),
        Err(error @ vague_ipc::IpcError::InvalidFrame) => Some(SessionStop::ProtocolError(error)),
        Err(error) => {
            outbound.enqueue(IpcFrame::handshake(ControlMessage::Error {
                code: ErrorCode::InvalidMessage,
            }));
            vague_common::log::error(format_args!(
                "读取网络模块控制消息失败，等待当前会话明确关闭：{error}"
            ));
            tokio::time::sleep(Duration::from_millis(20)).await;
            None
        }
    }
}

async fn wait_pending_core_unavailable(
    data_plane: &DataPlaneControl,
    pending_revision: Option<u64>,
) -> Result<(), watch::error::RecvError> {
    match pending_revision {
        Some(rev) => data_plane.wait_core_unavailable(rev).await,
        None => std::future::pending().await,
    }
}

pub(super) async fn run_server_control(
    listener: &Listener,
    data_plane: &DataPlaneControl,
    state_receiver: &mut watch::Receiver<DataPlaneState>,
    module: &mut Option<ModuleTask>,
    reader: &mut ServerFrameReader,
    outbound: &ServerOutbound,
    mut log_rx: broadcast::Receiver<ServerLogLine>,
) -> SessionStop {
    let pipeline_rx = data_plane.subscribe_pipeline();
    let tracker_rx = pipeline_rx.borrow().as_ref().map(|p| p.tracker().subscribe());
    let mut state = ControlLoopState {
        pending_core_unavailable: None,
        pending_messages: VecDeque::new(),
        pipeline_rx,
        tracker_rx,
        reload_tasks: JoinSet::new(),
        reload_streams: HashMap::new(),
    };
    let mut system = System::new();
    let self_pid = Pid::from_u32(std::process::id());
    let mut rss_tick = interval_at(Instant::now() + Duration::from_secs(1), Duration::from_secs(1));
    rss_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut log_open = true;
    loop {
        if state.pending_core_unavailable.is_none()
            && let Some(frame) = state.pending_messages.pop_front()
        {
            if let Some(ev) = dispatch_control_frame(
                data_plane,
                state_receiver,
                outbound,
                &mut state.pending_core_unavailable,
                &mut state.reload_tasks,
                &mut state.reload_streams,
                frame,
            )
            .await
            {
                return ev;
            }
            continue;
        }
        let pending_rev = state.pending_core_unavailable.map(|(rev, _)| rev);
        tokio::select! {
            biased;
            msg = reader.receive() => {
                if let Some(ev) = handle_incoming_read(msg, data_plane, state_receiver, outbound, &mut state).await {
                    return ev;
                }
            }
            res = wait_optional_module(module), if module.is_some() => {
                *module = None;
                let err = module_task_failure(res);
                let mut code = None;
                record_module_failure(err, data_plane, &mut code);
                return SessionStop::Failed(code.unwrap_or(ErrorCode::ShutdownFailed));
            }
            res = wait_pending_core_unavailable(data_plane, pending_rev), if pending_rev.is_some() => {
                if res.is_err() {
                    let err = ModuleFailure::runtime(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "等待数据面停止确认失败",
                    ));
                    let mut code = None;
                    record_module_failure(err, data_plane, &mut code);
                    return SessionStop::Failed(code.unwrap_or(ErrorCode::ShutdownFailed));
                }
                if let Some((_, stream_id)) = state.pending_core_unavailable.take() {
                    outbound.push_state(*state_receiver.borrow_and_update());
                    outbound.enqueue(IpcFrame::response(stream_id, ControlMessage::CoreUnavailableApplied));
                }
            }
            Some(joined) = state.reload_tasks.join_next_with_id(), if !state.reload_tasks.is_empty() => {
                handle_reload_join(data_plane, outbound, &mut state.reload_streams, joined);
            }
            changed = state_receiver.changed() => {
                if changed.is_ok() {
                    outbound.push_state(*state_receiver.borrow_and_update());
                }
            }
            changed = state.pipeline_rx.changed() => {
                if changed.is_ok() {
                    state.tracker_rx = state.pipeline_rx.borrow_and_update().as_ref().map(|p| p.tracker().subscribe());
                }
            }
            changed = wait_tracker_changed(&mut state.tracker_rx), if state.tracker_rx.is_some() => {
                if changed.is_ok() && let Some(rx) = state.tracker_rx.as_mut() {
                    outbound.replace_tracker(&rx.borrow_and_update().clone());
                } else {
                    state.tracker_rx = None;
                }
            }
            _ = rss_tick.tick() => {
                outbound.push_memory(sample_process_rss(&mut system, self_pid));
            }
            log_res = log_rx.recv(), if log_open => {
                handle_telemetry_log(log_res, outbound, &mut log_open);
            }
            accepted = listener.accept() => match accepted {
                Ok(c) => drop(c),
                Err(e) => {
                    vague_common::log::error(format_args!("接受网络模块候选连接失败：{e}"));
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
}

async fn wait_tracker_changed(
    tracker_rx: &mut Option<watch::Receiver<TrackerSnapshot>>,
) -> Result<(), watch::error::RecvError> {
    match tracker_rx.as_mut() {
        Some(rx) => rx.changed().await,
        None => std::future::pending().await,
    }
}

async fn wait_optional_module(
    module: &mut Option<ModuleTask>,
) -> Result<Result<(), ModuleFailure>, JoinError> {
    match module.as_mut() {
        Some(module) => (&mut module.task).await,
        None => std::future::pending().await,
    }
}

pub(super) fn module_task_failure(
    result: Result<Result<(), ModuleFailure>, JoinError>,
) -> ModuleFailure {
    match result {
        Ok(Err(error)) => error,
        Ok(Ok(())) => ModuleFailure::runtime(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "网络模块在收到停止请求前结束",
        )),
        Err(error) => ModuleFailure::runtime(io::Error::other(format!("网络模块任务失败：{error}"))),
    }
}

pub(super) fn record_module_failure(
    error: ModuleFailure,
    data_plane: &DataPlaneControl,
    error_code: &mut Option<ErrorCode>,
) -> ModuleFailure {
    let code = error.error_code();
    let message = data_plane.sanitize_error(&error.to_string(), None);
    vague_common::log::error(format_args!("{message}"));
    error_code.get_or_insert(code);
    error
}

pub(super) async fn handle_snapshot(
    data_plane: &DataPlaneControl,
    state_receiver: &mut watch::Receiver<DataPlaneState>,
    outbound: &ServerOutbound,
    stream_id: u64,
    snapshot: DataPlaneSnapshot,
) {
    let _op_guard = data_plane.control_op_lock.lock().await;
    let Some(revision) = data_plane.apply_snapshot(snapshot) else {
        outbound.enqueue(IpcFrame::response(
            stream_id,
            ControlMessage::Error {
                code: ErrorCode::InvalidConfiguration,
            },
        ));
        return;
    };
    if let Err(error) = data_plane.wait_system_proxy_apply(revision).await {
        vague_common::log::error(format_args!("系统代理入口应用失败：{}", error.message));
        outbound.enqueue(IpcFrame::response(
            stream_id,
            ControlMessage::Error { code: error.code },
        ));
        return;
    }
    let state = *state_receiver.borrow_and_update();
    outbound.push_state(state);
    outbound.enqueue(IpcFrame::response(stream_id, ControlMessage::SnapshotApplied));
}

pub(super) fn handle_reload_join(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    joined: Result<(TaskId, Result<(), ReloadTaskError>), JoinError>,
) {
    match joined {
        Ok((task_id, Ok(()))) => {
            if let Some((stream_id, kind)) = reload_streams.remove(&task_id) {
                let (ok_msg, _, _, _) = reload_kind_meta(kind);
                outbound.enqueue(IpcFrame::response(stream_id, ok_msg));
            }
        }
        Ok((task_id, Err((explicit_code, error)))) => {
            let Some((stream_id, kind)) = reload_streams.remove(&task_id) else {
                return;
            };
            let (_, default_code, err_prefix, _) = reload_kind_meta(kind);
            let code = explicit_code.unwrap_or(default_code);
            let sanitized = data_plane.sanitize_error(&error, None);
            vague_common::log::error(format_args!("{err_prefix}：{sanitized}"));
            outbound.enqueue(IpcFrame::response(stream_id, ControlMessage::Error { code }));
        }
        Err(error) => {
            let Some((stream_id, kind)) = reload_streams.remove(&error.id()) else {
                return;
            };
            let (_, code, _, join_prefix) = reload_kind_meta(kind);
            vague_common::log::error(format_args!("{join_prefix}：{error}"));
            outbound.enqueue(IpcFrame::response(stream_id, ControlMessage::Error { code }));
        }
    }
}

fn require_pipeline(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    stream_id: u64,
) -> Option<CorePipeline> {
    let pipeline = data_plane.pipeline();
    if pipeline.is_none() {
        outbound.enqueue(IpcFrame::response(
            stream_id,
            ControlMessage::Error {
                code: ErrorCode::PipelineUnavailable,
            },
        ));
    }
    pipeline
}

fn spawn_reload_rules(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    reload_tasks: &mut JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    stream_id: u64,
    rulesets: Option<Vec<String>>,
) {
    let Some(pipeline) = require_pipeline(data_plane, outbound, stream_id) else {
        return;
    };
    let handle = reload_tasks.spawn(async move {
        let target = rulesets.map_or(ReloadTarget::All, ReloadTarget::RuleSet);
        pipeline
            .reload_routing(target)
            .await
            .map(|_| ())
            .map_err(|e| (None, e.to_string()))
    });
    reload_streams.insert(handle.id(), (stream_id, ReloadKind::Rules));
}

fn spawn_probe_config_reload(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    reload_tasks: &mut JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    stream_id: u64,
) {
    let Some(pipeline) = require_pipeline(data_plane, outbound, stream_id) else {
        return;
    };
    let handle = reload_tasks.spawn(async move {
        pipeline
            .reload_probe_config()
            .await
            .map_err(|error| (None, error.to_string()))
    });
    reload_streams.insert(handle.id(), (stream_id, ReloadKind::ProbeConfig));
}

fn spawn_proxy_config_reload(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    reload_tasks: &mut JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    stream_id: u64,
) {
    let Some(pipeline) = require_pipeline(data_plane, outbound, stream_id) else {
        return;
    };
    let dp = data_plane.clone();
    let handle = reload_tasks.spawn(async move { coordinate_proxy_config_reload(dp, pipeline).await });
    reload_streams.insert(handle.id(), (stream_id, ReloadKind::ProxyConfig));
}

fn spawn_reload_geodata(
    data_plane: &DataPlaneControl,
    outbound: &ServerOutbound,
    reload_tasks: &mut JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    stream_id: u64,
) {
    let Some(pipeline) = require_pipeline(data_plane, outbound, stream_id) else {
        return;
    };
    let handle = reload_tasks.spawn(async move {
        pipeline
            .reload_routing(ReloadTarget::GeoData { force: true })
            .await
            .map(|_| ())
            .map_err(|e| (None, e.to_string()))
    });
    reload_streams.insert(handle.id(), (stream_id, ReloadKind::GeoData));
}

fn handle_get_rules(data_plane: &DataPlaneControl, outbound: &ServerOutbound, stream_id: u64) {
    let Some(pipeline) = require_pipeline(data_plane, outbound, stream_id) else {
        return;
    };
    let rules = pipeline.routing().rules_snapshot();
    match encode_rules_chunks(stream_id, &rules) {
        Ok(chunks) => outbound.enqueue_all(chunks),
        Err(error) => {
            vague_common::log::warning(format_args!("编码规则快照失败：{error}"));
            outbound.enqueue(IpcFrame::response(
                stream_id,
                ControlMessage::Error {
                    code: ErrorCode::InvalidMessage,
                },
            ));
        }
    }
}

async fn dispatch_control_frame(
    data_plane: &DataPlaneControl,
    state_receiver: &mut watch::Receiver<DataPlaneState>,
    outbound: &ServerOutbound,
    pending_core_unavailable: &mut Option<(u64, u64)>,
    reload_tasks: &mut JoinSet<Result<(), ReloadTaskError>>,
    reload_streams: &mut HashMap<TaskId, (u64, ReloadKind)>,
    frame: IpcFrame,
) -> Option<SessionStop> {
    let stream_id = frame.header.stream_id;
    match frame.message {
        ControlMessage::Shutdown => return Some(SessionStop::Shutdown(stream_id)),
        ControlMessage::CoreUnavailable => {
            *pending_core_unavailable = Some((data_plane.mark_core_unavailable(), stream_id));
        }
        ControlMessage::ApplySnapshot { snapshot } => {
            handle_snapshot(data_plane, state_receiver, outbound, stream_id, snapshot).await;
        }
        ControlMessage::ReloadRules { rulesets } => {
            spawn_reload_rules(
                data_plane,
                outbound,
                reload_tasks,
                reload_streams,
                stream_id,
                rulesets,
            );
        }
        ControlMessage::ReloadProbeConfig => {
            spawn_probe_config_reload(data_plane, outbound, reload_tasks, reload_streams, stream_id);
        }
        ControlMessage::ReloadProxyConfig => {
            spawn_proxy_config_reload(data_plane, outbound, reload_tasks, reload_streams, stream_id);
        }
        ControlMessage::ReloadGeoData => {
            spawn_reload_geodata(data_plane, outbound, reload_tasks, reload_streams, stream_id);
        }
        ControlMessage::GetRules => handle_get_rules(data_plane, outbound, stream_id),
        ControlMessage::CloseConnection { id } => {
            if let Some(p) = require_pipeline(data_plane, outbound, stream_id) {
                let closed = p.tracker().close_connection(id);
                outbound.enqueue(IpcFrame::response(
                    stream_id,
                    ControlMessage::ConnectionClosed { id, closed },
                ));
            }
        }
        ControlMessage::CloseAllConnections => {
            if let Some(p) = require_pipeline(data_plane, outbound, stream_id) {
                let count = p.tracker().close_all_connections();
                outbound.enqueue(IpcFrame::response(
                    stream_id,
                    ControlMessage::AllConnectionsClosed { count },
                ));
            }
        }
        _ => outbound.enqueue(IpcFrame::response(
            stream_id,
            ControlMessage::Error {
                code: ErrorCode::InvalidMessage,
            },
        )),
    }
    None
}
