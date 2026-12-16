use std::fmt;
use std::sync::Arc;

use tokio::sync::watch;
use vague_core::pipeline::CorePipeline;
use vague_core::routing::RoutingMode;

use super::super::{DataPlaneSnapshot, DataPlaneState, ErrorCode};
use super::types::{
    DataPlaneControl, DataPlaneEntry, DataPlaneInputs, ProxyApplyError, ProxyApplyStatus,
};

impl DataPlaneControl {
    /// 注册共享 `CorePipeline`，在同步互斥锁保护下同步有效路由模式与 QUIC 拦截策略再发布，消除启动竞态。
    pub(crate) fn register_pipeline(&self, pipeline: CorePipeline) {
        let mut sync = self
            .policy_sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = self.snapshot();
        let effective_mode = sync
            .explicit_mode
            .or_else(|| snapshot.as_ref().map(|snapshot| snapshot.routing_mode));
        if let Some(mode) = effective_mode {
            pipeline.set_mode(mode);
        }
        let effective_block_quic = sync
            .explicit_block_quic_proxy
            .or_else(|| snapshot.as_ref().map(|snapshot| snapshot.block_quic_proxy));
        if let Some(enabled) = effective_block_quic {
            pipeline.set_block_quic_proxy(enabled);
        }
        pipeline.set_probe_group(
            snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.probe_group_name.clone()),
        );
        sync.pipeline = Some(pipeline.clone());
        let _ = self.pipeline.send_replace(Some(pipeline));
    }

    /// 显式切换路由模式并记录会话级权威模式，防止后续迟到快照回退。
    pub(crate) fn set_mode(&self, mode: RoutingMode) -> bool {
        let mut sync = self
            .policy_sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(pipeline) = sync.pipeline.clone() else {
            return false;
        };
        sync.explicit_mode = Some(mode);
        pipeline.set_mode(mode);
        true
    }

    /// 显式切换 QUIC 代理拦截开关并记录会话级权威值；pipeline 尚未注册时不写入显式状态，避免锁死后续快照。
    pub(crate) fn set_block_quic_proxy(&self, enabled: bool) -> bool {
        let mut sync = self
            .policy_sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(pipeline) = sync.pipeline.clone() else {
            return false;
        };
        sync.explicit_block_quic_proxy = Some(enabled);
        pipeline.set_block_quic_proxy(enabled);
        true
    }

    pub(crate) fn pipeline(&self) -> Option<CorePipeline> {
        self.pipeline.borrow().clone()
    }

    pub(crate) fn subscribe_pipeline(&self) -> watch::Receiver<Option<CorePipeline>> {
        self.pipeline.subscribe()
    }

    pub(crate) fn set_proxy_stop_handle(
        &self,
        handle: Option<vague_core::inbound::http_proxy::HttpProxyStopHandle>,
    ) {
        *self
            .proxy_stop_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = handle;
    }

    pub(crate) fn stop_active_proxy_now(&self) {
        if let Some(handle) = self
            .proxy_stop_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            handle.stop();
        }
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<DataPlaneSnapshot>> {
        self.inputs.borrow().snapshot.clone()
    }

    pub(crate) async fn snapshots_changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.inputs.changed().await
    }

    pub(crate) fn inputs(&self) -> DataPlaneInputs {
        self.inputs.borrow().clone()
    }

    pub(crate) fn log_tun_failure(
        &self,
        stage: &'static str,
        error: &dyn fmt::Display,
        snapshot: Option<&DataPlaneSnapshot>,
    ) {
        let message = self.sanitize_error(&error.to_string(), snapshot);
        vague_common::log::error(format_args!(
            "网络模块TUN 数据面失败，阶段：{stage}；原因：{message}"
        ));
    }

    pub(crate) fn sanitize_error(
        &self,
        message: &str,
        snapshot: Option<&DataPlaneSnapshot>,
    ) -> String {
        let current_snapshot = self.inputs.borrow().snapshot.clone();
        let mut sanitized = message.to_owned();
        let mut secrets = vec![self.session_token.to_argument()];
        for snapshot in [snapshot, current_snapshot.as_deref()].into_iter().flatten() {
            secrets.push(snapshot.ss_proxy.password.clone());
            secrets.extend(snapshot.ss_proxy.user_psks.values().cloned());
        }
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
            sanitized = sanitized.replace(secret, "[已脱敏]");
        }
        sanitized = sanitized
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        truncate_log_message(&mut sanitized, 4096);
        sanitized
    }

    pub(super) fn apply_snapshot(&self, mut snapshot: DataPlaneSnapshot) -> Option<u64> {
        snapshot.tun.apply_device_default();
        if snapshot.validate().is_err() {
            return None;
        }
        let (routing_mode, block_quic_proxy, probe_group_name) = (
            snapshot.routing_mode,
            snapshot.block_quic_proxy,
            snapshot.probe_group_name.clone(),
        );
        let mut applied_revision = 0;
        {
            let sync = self
                .policy_sync
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.input_sender.send_modify(|inputs| {
                inputs.revision = inputs.revision.wrapping_add(1);
                inputs.snapshot_revision = inputs.revision;
                applied_revision = inputs.revision;
                inputs.snapshot = Some(Arc::new(snapshot));
                inputs.core_available = true;
                inputs.readiness.tun = false;
                inputs.readiness.system_proxy = false;
                inputs.readiness.failed = false;
            });
            if let Some(pipeline) = sync.pipeline.as_ref() {
                if sync.explicit_mode.is_none() {
                    pipeline.set_mode(routing_mode);
                }
                if sync.explicit_block_quic_proxy.is_none() {
                    pipeline.set_block_quic_proxy(block_quic_proxy);
                }
                pipeline.set_probe_group(probe_group_name);
            }
        }
        self.refresh_state();
        Some(applied_revision)
    }

    pub(super) fn mark_core_unavailable(&self) -> u64 {
        let mut tun_active = false;
        let mut revision = 0;
        self.input_sender.send_modify(|inputs| {
            inputs.revision = inputs.revision.wrapping_add(1);
            inputs.core_unavailable_revision = inputs.revision;
            inputs.core_available = false;
            inputs.readiness.tun = false;
            inputs.readiness.system_proxy = false;
            tun_active = inputs.readiness.tun_active;
            revision = inputs.core_unavailable_revision;
        });
        self.refresh_state();
        if !tun_active {
            self.acknowledge_core_unavailable(DataPlaneEntry::Tun, revision);
        }
        revision
    }

    pub(crate) fn acknowledge_core_unavailable(&self, entry: DataPlaneEntry, revision: u64) {
        self.unavailable_acks.send_modify(|acks| {
            let acknowledged = match entry {
                DataPlaneEntry::Tun => &mut acks.tun,
                DataPlaneEntry::SystemProxy => &mut acks.system_proxy,
            };
            *acknowledged = (*acknowledged).max(revision);
        });
    }

    pub(super) async fn wait_core_unavailable(
        &self,
        revision: u64,
    ) -> Result<(), watch::error::RecvError> {
        let mut acknowledgements = self.unavailable_acks.subscribe();
        loop {
            let current = *acknowledgements.borrow_and_update();
            if current.tun >= revision && current.system_proxy >= revision {
                return Ok(());
            }
            acknowledgements.changed().await?;
        }
    }

    fn set_ready(&self, entry: DataPlaneEntry, snapshot_revision: u64, ready: bool) {
        self.input_sender.send_modify(|inputs| {
            if inputs.snapshot_revision != snapshot_revision {
                return;
            }
            match entry {
                DataPlaneEntry::Tun => inputs.readiness.tun = ready,
                DataPlaneEntry::SystemProxy => inputs.readiness.system_proxy = ready,
            }
        });
        self.refresh_state();
    }

    pub(crate) fn set_tun_ready(&self, snapshot_revision: u64, ready: bool) {
        self.set_ready(DataPlaneEntry::Tun, snapshot_revision, ready);
    }

    pub(crate) fn set_tun_active(&self, snapshot_revision: u64, active: bool) {
        // 核心故障确认须等活跃 TUN 服务强停旧 SS scope；ready 状态不能代表服务存活。
        let mut acknowledged_revision = None;
        self.input_sender.send_modify(|inputs| {
            if active {
                inputs.readiness.tun_active = true;
                inputs.readiness.tun_active_revision = snapshot_revision;
            } else if inputs.readiness.tun_active_revision == snapshot_revision {
                inputs.readiness.tun_active = false;
                acknowledged_revision = Some(inputs.core_unavailable_revision);
            }
        });
        if let Some(revision) = acknowledged_revision {
            self.acknowledge_core_unavailable(DataPlaneEntry::Tun, revision);
        }
    }

    pub(crate) fn set_system_proxy_ready(&self, snapshot_revision: u64, ready: bool) {
        self.set_ready(DataPlaneEntry::SystemProxy, snapshot_revision, ready);
    }

    pub(super) fn report_system_proxy_apply(&self, revision: u64, error: Option<ProxyApplyError>) {
        self.proxy_apply
            .send_replace(ProxyApplyStatus { revision, error });
    }

    pub(super) async fn wait_system_proxy_apply(
        &self,
        revision: u64,
    ) -> Result<(), ProxyApplyError> {
        if !self.proxy_apply_required {
            return Ok(());
        }
        let mut applied = self.proxy_apply.subscribe();
        loop {
            let status = applied.borrow_and_update().clone();
            if status.revision >= revision {
                return status.error.map_or(Ok(()), Err);
            }
            applied.changed().await.map_err(|_| ProxyApplyError {
                code: ErrorCode::ProxyListenerFailed,
                message: "系统代理应用确认通道已关闭".to_string(),
            })?;
        }
    }

    fn refresh_state(&self) {
        let inputs = self.inputs.borrow();
        let state = match inputs.snapshot.as_ref() {
            None => DataPlaneState::Starting,
            Some(_) if inputs.readiness.failed => DataPlaneState::Failed,
            Some(snapshot) if !snapshot.tun.enabled && !snapshot.system_proxy.enabled => {
                DataPlaneState::Stopped
            }
            Some(_) if !inputs.core_available => DataPlaneState::Starting,
            Some(snapshot)
                if (!snapshot.tun.enabled || inputs.readiness.tun)
                    && (!snapshot.system_proxy.enabled || inputs.readiness.system_proxy) =>
            {
                DataPlaneState::Running
            }
            Some(_) => DataPlaneState::Starting,
        };
        self.states.send_replace(state);
    }

    pub(crate) fn publish_state(&self, state: DataPlaneState) {
        if state == DataPlaneState::Failed {
            self.input_sender
                .send_modify(|inputs| inputs.readiness.failed = true);
        }
        self.states.send_replace(state);
    }
}

fn truncate_log_message(message: &mut String, max_bytes: usize) {
    if message.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message.push('…');
}
