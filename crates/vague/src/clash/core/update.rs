use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::app::config;

use super::super::api::{Configs, ControllerClient};
use super::super::config_merge;
use super::bootstrap::{RuleYamlCommit, remaining_budget};
use super::guards::{ProcessOwner, UpdateFailureGuard, process_status_error};
use super::lifecycle::{acquire_lifecycle_operation, ensure_stop_epoch, start_core_with_config_locked};
use super::snapshot::{
    advance_config_version, clear_managed_session_for, ensure_candidate_uses_current_controlled_spec,
    get_controller_snapshot, managed_process_for, mark_snapshot_applying, matches_lease_revision,
    snapshot_cell,
};
use super::types::{
    ControllerSnapshot, CoreAvailability, CoreError, PROCESS_STATUS_CHECK_TIMEOUT, SupervisorStatus,
};

pub(super) async fn on_config_changed_supervised<F>(
    root: PathBuf,
    stop_epoch: u64,
    read_config: F,
) -> Result<(), CoreError>
where
    F: FnOnce() -> config::AppConfig + Send,
{
    let (_sequence, _operation) = acquire_lifecycle_operation(stop_epoch).await?;
    ensure_stop_epoch(stop_epoch)?;
    let cfg = read_config();

    if cfg.configs.iter().any(|entry| entry.enabled)
        && let Some(lease) = get_controller_snapshot()?
        && let Some(process) = managed_process_for(lease.core_identity())?
    {
        let status = process
            .check_status_until(tokio::time::Instant::now() + PROCESS_STATUS_CHECK_TIMEOUT)
            .await;
        if status == SupervisorStatus::CheckError {
            return Err(CoreError::ProcessStatus);
        }
        if status == SupervisorStatus::Alive && lease.is_current() {
            ensure_stop_epoch(stop_epoch)?;
            let candidate = Arc::new(config_merge::merge_config(
                &root,
                &cfg,
                lease.candidate().listener().as_ref().clone(),
                lease.candidate().controller().as_ref().clone(),
            )?);
            ensure_stop_epoch(stop_epoch)?;
            return apply_candidate_update_locked(&lease, candidate).await;
        }
    }

    start_core_with_config_locked(root, cfg, stop_epoch).await
}

async fn execute_remote_candidate_update(
    lease: &ControllerSnapshot,
    candidate: Arc<config_merge::RuntimeCandidate>,
    process: &ProcessOwner,
    failure_guard: &mut Option<UpdateFailureGuard>,
) -> Result<(), CoreError> {
    lease
        .controller_client()
        .put_config_payload(
            candidate.yaml(),
            remaining_budget(tokio::time::Instant::now() + Duration::from_secs(5))?,
        )
        .await
        .map_err(|error| CoreError::Controller(error.to_string()))?;
    if !is_applying_snapshot_current(lease)? {
        return Err(CoreError::StaleSnapshot);
    }
    let actual = lease
        .controller_client()
        .get_configs(Duration::from_secs(5))
        .await
        .map_err(|error| CoreError::Controller(error.to_string()))?;
    verify_general_config(&candidate, &actual)?;
    sync_probe_group_selection(lease.controller_client(), &candidate, Duration::from_secs(2))
        .await;
    let status = process
        .check_status_until(tokio::time::Instant::now() + PROCESS_STATUS_CHECK_TIMEOUT)
        .await;
    if !is_applying_snapshot_current(lease)? || status != SupervisorStatus::Alive {
        if status != SupervisorStatus::Alive {
            return Err(process_status_error(status));
        }
        return Err(CoreError::StaleSnapshot);
    }
    let mut rule_commit = RuleYamlCommit::write(&candidate)?;
    let advanced = advance_config_version(lease, candidate);
    if advanced.is_ok() {
        rule_commit.commit();
        if let Some(guard) = failure_guard.as_mut() {
            guard.disarm();
        }
        crate::log::info(format_args!("Clash 核心配置热更新成功"));
    }
    advanced
}

pub(super) async fn apply_candidate_update_locked(
    lease: &ControllerSnapshot,
    candidate: Arc<config_merge::RuntimeCandidate>,
) -> Result<(), CoreError> {
    let mut remote_update_started = false;
    let mut process_for_update: Option<Arc<ProcessOwner>> = None;
    let mut failure_guard: Option<UpdateFailureGuard> = None;
    let result = async {
        if !lease.is_current() {
            return Err(CoreError::StaleSnapshot);
        }
        ensure_candidate_uses_current_controlled_spec(lease, &candidate)?;
        let process =
            managed_process_for(lease.core_identity())?.ok_or(CoreError::StaleSnapshot)?;
        process_for_update = Some(process.clone());
        if !lease.is_current() {
            return Err(CoreError::StaleSnapshot);
        }
        let guard = failure_guard.insert(UpdateFailureGuard::new(process.clone()));
        guard.arm();
        remote_update_started = true;
        mark_snapshot_applying(lease)?;
        execute_remote_candidate_update(lease, candidate, &process, &mut failure_guard).await
    }
    .await;
    if result.is_ok() {
        crate::clash::stream::reset_revision((lease.core_generation(), lease.config_version()))
            .await;
        if let Err(error) = crate::clash::stream::start().await {
            crate::log::error(format_args!("配置更新后重建核心数据流失败：{error}"));
        }
    }
    if result.is_err() && remote_update_started {
        // 远端写入结果不确定时，在释放写锁前撤销整个旧lease并通知监督器。
        if let Some(guard) = failure_guard.as_ref() {
            guard.invalidate();
        }
        if let Some(process) = process_for_update.as_ref() {
            process.stop_and_join().await?;
            clear_managed_session_for(lease.core_identity());
        }
    }
    drop(failure_guard);
    result
}

fn is_applying_snapshot_current(lease: &ControllerSnapshot) -> Result<bool, CoreError> {
    let current = snapshot_cell().read().map_err(|_| CoreError::Lock)?;
    Ok(current.as_ref().is_some_and(|snapshot| {
        matches_lease_revision(snapshot, lease, CoreAvailability::Applying)
    }))
}

pub(super) async fn sync_probe_group_selection(
    controller: &ControllerClient,
    candidate: &config_merge::RuntimeCandidate,
    timeout: Duration,
) {
    let Some(group) = candidate.probe_group_name() else {
        return;
    };
    let configured = crate::app::probe_config::try_get().and_then(|cfg| cfg.probe_proxy);
    let target = match configured {
        Some(ref configured_target) if candidate.has_probe_member(configured_target) => {
            configured_target.as_str()
        }
        other => {
            let Some(first) = candidate.first_probe_member() else {
                return;
            };
            match other {
                Some(missing) => crate::log::warning(format_args!(
                    "当前配置未包含已选探测代理 {missing}，专属策略组 {group} 已回退选中首个成员 {first}"
                )),
                None => crate::log::info(format_args!(
                    "未配置探测代理，专属策略组 {group} 已默认选中首个成员 {first}"
                )),
            }
            first
        }
    };
    if timeout.is_zero() {
        crate::log::warning(format_args!(
            "核心启动剩余预算不足，已跳过专属策略组 {group} 切换至 {target}"
        ));
        return;
    }
    if let Err(error) = controller.select_proxy(group, target, timeout).await {
        crate::log::warning(format_args!(
            "同步切换专属探测策略组 {group} 至 {target} 失败（不阻断核心就绪）：{error}"
        ));
    }
}

pub(super) fn verify_general_config(
    candidate: &config_merge::RuntimeCandidate,
    actual: &Configs,
) -> Result<(), CoreError> {
    let tun_enabled = actual
        .tun
        .as_ref()
        .and_then(|tun| tun.get("enable"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if actual.mode != candidate.expected_mode()
        || actual.log_level != candidate.expected_log_level()
        || actual.ipv6 != candidate.expected_ipv6()
        || actual.allow_lan
        || actual.port != 0
        || actual.socks_port != 0
        || actual.mixed_port != 0
        || tun_enabled
    {
        return Err(CoreError::Controller(
            "GET /configs 与受控候选不一致".into(),
        ));
    }
    Ok(())
}
