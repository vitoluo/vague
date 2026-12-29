use std::{io, sync::Arc};

use tokio::sync::{mpsc, watch};
use vague_core::tun::{self, TunConfig, TunCoreFlowControl, TunDevice};
use vague_ipc::{DataPlaneSnapshot, DataPlaneState};
use vague_rule::proxy_config::ProxyConfig;

use super::{needs_tun_restart, ss_proxy_config};
use crate::daemon::types::{DataPlaneControl, DataPlaneEntry, TunReloadRequest};

pub(super) struct LiveSnapshot {
    pub(super) control: DataPlaneControl,
    pub(super) current: Arc<DataPlaneSnapshot>,
    pub(super) current_cfg: Arc<ProxyConfig>,
    pub(super) core_control: TunCoreFlowControl,
    pub(super) network_exclusions: Arc<[smoltcp::wire::IpCidr]>,
    pub(super) snapshot_revision: u64,
    pub(super) tun_active_revision: u64,
    pub(super) core_unavailable_revision: u64,
    pub(super) pool_rev_rx: watch::Receiver<u64>,
    pub(super) initial_pool_rev: u64,
    pub(super) tun_v4_pool: (std::net::Ipv4Addr, u8),
    pub(super) ipv6_stack_available: bool,
}

impl LiveSnapshot {
    pub(super) async fn apply(&mut self) -> io::Result<bool> {
        let inputs = self.control.inputs();
        if inputs.core_unavailable_revision > self.core_unavailable_revision {
            self.stop_core_flows(inputs.core_unavailable_revision)
                .await?;
            self.core_unavailable_revision = inputs.core_unavailable_revision;
        }

        let Some(snapshot) = inputs.snapshot else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TUN 数据面快照在运行时被清空",
            ));
        };
        if inputs.snapshot_revision <= self.snapshot_revision {
            return Ok(false);
        }

        if needs_tun_restart(&self.current, &snapshot) {
            self.current = snapshot;
            self.snapshot_revision = inputs.snapshot_revision;
            self.control.set_tun_ready(self.snapshot_revision, false);
            self.control.publish_state(DataPlaneState::Starting);
            return Ok(true);
        }

        let ss_proxy = ss_proxy_config(&snapshot);
        let input_revision = self.core_control.publish(ss_proxy);
        self.core_control.wait_applied(input_revision).await?;
        self.current = snapshot;
        self.snapshot_revision = inputs.snapshot_revision;
        self.tun_active_revision = inputs.snapshot_revision;
        self.control.set_tun_active(self.tun_active_revision, true);

        if inputs.core_unavailable_revision > inputs.snapshot_revision {
            self.stop_core_flows(inputs.core_unavailable_revision)
                .await?;
            self.core_unavailable_revision = inputs.core_unavailable_revision;
        } else {
            self.control.set_tun_ready(self.snapshot_revision, true);
        }
        Ok(false)
    }

    async fn stop_core_flows(&self, event_revision: u64) -> io::Result<()> {
        stop_core_flows_with_callbacks(
            &self.core_control,
            event_revision,
            || self.control.set_tun_ready(self.snapshot_revision, false),
            |entry, revision| self.control.acknowledge_core_unavailable(entry, revision),
        )
        .await
    }
}

pub(super) async fn stop_core_flows_with_callbacks(
    core_control: &TunCoreFlowControl,
    event_revision: u64,
    mark_tun_not_ready: impl FnOnce(),
    acknowledge: impl FnOnce(DataPlaneEntry, u64),
) -> io::Result<()> {
    mark_tun_not_ready();
    let flow_revision = core_control.mark_unavailable();
    core_control.wait_unavailable(flow_revision).await?;
    acknowledge(DataPlaneEntry::Tun, event_revision);
    Ok(())
}

pub(super) async fn recv_tun_reload(
    rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
) -> Option<TunReloadRequest> {
    match rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn preflight_tun_reload(
    current_cfg: &ProxyConfig,
    control: &DataPlaneControl,
    snapshot: &DataPlaneSnapshot,
    ipv6_stack_available: bool,
    req: TunReloadRequest,
) -> Option<(TunReloadRequest, Option<Box<TunDevice>>)> {
    let prepared = match tun::prepare(TunConfig {
        device: &req.config.tun.device,
        mtu: req.config.tun.mtu,
        fake_ip_pools: req.pools,
        ipv6_stack_available,
    })
    .await
    {
        Ok(p) => p,
        Err(error) => {
            control.log_tun_failure("TUN 候选配置准备", &error, Some(snapshot));
            // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
            let _ = req
                .reply
                .send(Err(vague_ipc::ErrorCode::InitializationFailed));
            return None;
        }
    };
    if req.config.tun.device != current_cfg.tun.device {
        // 设备名变更时在旧设备存活期间先试开候选设备，冲突可零中断保旧。
        match tun::open_prepared(prepared).await {
            Ok(device) => Some((req, Some(Box::new(device)))),
            Err(error) => {
                control.log_tun_failure("TUN 候选设备创建", &error, Some(snapshot));
                let code = if tun::is_named_device_conflict(&error) {
                    vague_ipc::ErrorCode::TunDeviceNameConflict
                } else {
                    vague_ipc::ErrorCode::InitializationFailed
                };
                // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
                let _ = req.reply.send(Err(code));
                None
            }
        }
    } else {
        Some((req, None))
    }
}

pub(super) async fn wait_for_pool_change(
    watcher: &mut Option<(watch::Receiver<u64>, u64)>,
) -> Result<(), watch::error::RecvError> {
    match watcher.as_mut() {
        Some((rx, initial_rev)) => {
            if *rx.borrow() != *initial_rev {
                return Ok(());
            }
            rx.changed().await
        }
        None => std::future::pending().await,
    }
}

pub(super) async fn wait_for_live_snapshot(
    live: &mut Option<LiveSnapshot>,
) -> Result<(), watch::error::RecvError> {
    match live.as_mut() {
        Some(live) => {
            let inputs = live.control.inputs();
            if inputs.snapshot_revision > live.snapshot_revision
                || inputs.core_unavailable_revision > live.core_unavailable_revision
            {
                return Ok(());
            }
            live.control.snapshots_changed().await
        }
        None => std::future::pending().await,
    }
}
