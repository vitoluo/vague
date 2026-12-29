use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::config::app_config as config;

use super::super::api::ControllerClient;
use super::super::config_merge;
use super::bootstrap::RuleYamlCommit;
use super::guards::{ProcessOwner, UpdateFailureGuard, process_status_error};
use super::lifecycle::{acquire_lifecycle_operation, ensure_stop_epoch, start_core_with_config_locked};
use super::snapshot::{
    advance_config_version, clear_managed_session_for, get_controller_snapshot,
    managed_process_for, mark_snapshot_applying, matches_lease_revision, snapshot_cell,
};
use super::types::{ControllerSnapshot, CoreAvailability, CoreError, SupervisorStatus};

pub(super) async fn on_config_changed_supervised<F>(
    root: PathBuf,
    stop_epoch: u64,
    read_config: F,
) -> Result<(), CoreError>
where
    F: FnOnce() -> config::AppConfig + Send,
{
    let _lifecycle = acquire_lifecycle_operation(stop_epoch).await?;
    let cfg = read_config();

    if cfg.configs.iter().any(|entry| entry.enabled)
        && let Some(lease) = get_controller_snapshot()?
        && let Some(process) = managed_process_for(lease.core_identity())?
    {
        let status = process.current_status();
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
) -> Result<ControllerSnapshot, CoreError> {
    lease
        .controller_client()
        .put_config_payload(candidate.yaml(), Duration::from_secs(5))
        .await
        .map_err(|error| CoreError::Controller(error.to_string()))?;
    if !is_applying_snapshot_current(lease)? {
        return Err(CoreError::StaleSnapshot);
    }
    sync_probe_group_selection(lease.controller_client(), &candidate, Duration::from_secs(2))
        .await;
    let status = process.current_status();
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
        let process =
            managed_process_for(lease.core_identity())?.ok_or(CoreError::StaleSnapshot)?;
        mark_snapshot_applying(lease)?;
        process_for_update = Some(process.clone());
        let guard = failure_guard.insert(UpdateFailureGuard::new(process.clone()));
        guard.arm();
        remote_update_started = true;
        execute_remote_candidate_update(lease, candidate, &process, &mut failure_guard).await
    }
    .await;
    if let Ok(next_lease) = &result {
        crate::clash::stream::reset_revision((lease.core_generation(), lease.config_version()))
            .await;
        crate::clash::stream::start_for_snapshot(next_lease.clone()).await;
    }
    if let Err(orig_error) = result {
        if remote_update_started {
            // 远端写入结果不确定时，在释放写锁前撤销整个旧lease并通知监督器。
            if let Some(guard) = failure_guard.as_ref() {
                guard.invalidate();
            }
            if let Some(process) = process_for_update.as_ref() {
                let stop_result = process.stop_and_join().await;
                clear_managed_session_for(lease.core_identity());
                if let Err(cleanup_error) = stop_result {
                    return Err(CoreError::Cleanup(format!(
                        "{orig_error}；同时回收核心失败：{cleanup_error}"
                    )));
                }
            }
        }
        return Err(orig_error);
    }
    Ok(())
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
    let configured = crate::config::probe::try_get().and_then(|cfg| cfg.probe_proxy);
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
