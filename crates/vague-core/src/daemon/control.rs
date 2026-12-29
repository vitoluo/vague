use std::fmt;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use vague_core::inbound::http_proxy::HttpProxyStopHandle;
use vague_core::pipeline::CorePipeline;
use vague_ipc::{DataPlaneSnapshot, DataPlaneState, ErrorCode};
use vague_rule::proxy_config::ProxyConfig;

use super::types::{
    DataPlaneControl, DataPlaneEntry, DataPlaneInputs, ProxyApplyError, ProxyApplyStatus,
    ProxyReloadRequest, TunReloadRequest,
};

impl DataPlaneControl {
    /// 注册共享 `CorePipeline` 并同步当前快照中的专属探测策略组名。
    pub(super) fn register_pipeline(&self, pipeline: CorePipeline) {
        let _sync_guard = self
            .pipeline_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let snapshot = self.snapshot();
        pipeline.set_probe_group(
            snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.probe_group_name.clone()),
        );
        let _ = self.pipeline.send_replace(Some(pipeline));
    }

    pub(super) fn proxy_config(&self) -> Arc<ProxyConfig> {
        Arc::clone(
            &self
                .proxy_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub(super) fn set_proxy_config(&self, config: Arc<ProxyConfig>) {
        *self
            .proxy_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = config;
    }

    pub(super) fn take_proxy_reload_rx(&self) -> Option<mpsc::Receiver<ProxyReloadRequest>> {
        self.proxy_reload_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub(super) fn take_tun_reload_rx(&self) -> Option<mpsc::Receiver<TunReloadRequest>> {
        self.tun_reload_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub(super) fn pipeline(&self) -> Option<CorePipeline> {
        self.pipeline.borrow().clone()
    }

    pub(super) fn subscribe_pipeline(&self) -> watch::Receiver<Option<CorePipeline>> {
        self.pipeline.subscribe()
    }

    pub(super) fn set_proxy_stop_handle(&self, handle: Option<HttpProxyStopHandle>) {
        *self
            .proxy_stop_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handle;
    }

    pub(super) fn stop_active_proxy_now(&self) {
        if let Some(handle) = self
            .proxy_stop_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            handle.stop();
        }
    }

    pub(super) fn snapshot(&self) -> Option<Arc<DataPlaneSnapshot>> {
        self.inputs.borrow().snapshot.clone()
    }

    pub(super) async fn snapshots_changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.inputs.changed().await
    }

    pub(super) fn inputs(&self) -> DataPlaneInputs {
        self.inputs.borrow().clone()
    }

    pub(super) fn log_tun_failure(
        &self,
        stage: &'static str,
        error: &dyn fmt::Display,
        snapshot: Option<&DataPlaneSnapshot>,
    ) {
        let message = self.sanitize_error(&error.to_string(), snapshot);
        vague_common::log::error(format_args!(
            "网络模块 TUN 数据面失败，阶段：{stage}；原因：{message}"
        ));
    }

    pub(super) fn sanitize_error(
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
        truncate_log_message(&sanitized, 4096)
    }

    pub(super) fn apply_snapshot(&self, snapshot: DataPlaneSnapshot) -> Option<u64> {
        if snapshot.validate().is_err() {
            return None;
        }
        let probe_group_name = snapshot.probe_group_name.clone();
        let mut applied_revision = 0;
        {
            let _sync_guard = self
                .pipeline_sync
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            if let Some(pipeline) = self.pipeline() {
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

    pub(super) fn acknowledge_core_unavailable(&self, entry: DataPlaneEntry, revision: u64) {
        self.unavailable_acks.send_modify(|acks| {
            let slot = match entry {
                DataPlaneEntry::Tun => &mut acks.tun,
                DataPlaneEntry::SystemProxy => &mut acks.system_proxy,
            };
            *slot = (*slot).max(revision);
        });
    }

    pub(super) async fn wait_core_unavailable(
        &self,
        revision: u64,
    ) -> Result<(), watch::error::RecvError> {
        let mut acknowledgements = self.unavailable_acks.subscribe();
        loop {
            let acks = *acknowledgements.borrow_and_update();
            if acks.tun >= revision && acks.system_proxy >= revision {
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

    pub(super) fn set_tun_ready(&self, snapshot_revision: u64, ready: bool) {
        self.set_ready(DataPlaneEntry::Tun, snapshot_revision, ready);
    }

    pub(super) fn set_tun_active(&self, snapshot_revision: u64, active: bool) {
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

    pub(super) fn set_system_proxy_ready(&self, snapshot_revision: u64, ready: bool) {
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
            Some(_) if inputs.readiness.failed => DataPlaneState::Failed,
            Some(snapshot) if !snapshot.tun_enabled && !snapshot.system_proxy_enabled => {
                DataPlaneState::Stopped
            }
            Some(snapshot)
                if inputs.core_available
                    && (!snapshot.tun_enabled || inputs.readiness.tun)
                    && (!snapshot.system_proxy_enabled || inputs.readiness.system_proxy) =>
            {
                DataPlaneState::Running
            }
            None | Some(_) => DataPlaneState::Starting,
        };
        self.states.send_replace(state);
    }

    pub(super) fn publish_state(&self, state: DataPlaneState) {
        if state == DataPlaneState::Failed {
            self.input_sender
                .send_modify(|inputs| inputs.readiness.failed = true);
        }
        self.states.send_replace(state);
    }
}

pub(super) fn truncate_log_message(message: &str, max_bytes: usize) -> String {
    if message.len() <= max_bytes {
        return message.to_owned();
    }
    let end = message.floor_char_boundary(max_bytes);
    let mut truncated = String::with_capacity(end + 3);
    truncated.push_str(&message[..end]);
    truncated.push('…');
    truncated
}
