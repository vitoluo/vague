use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::super::api::ControllerClient;
use super::super::config_merge;
use super::bootstrap::{
    RuleYamlCommit, await_startup_step, commit_ready_session, remaining_budget,
};
use super::discovery::find_core;
use super::guards::{ProcessOwner, StartOperation, process_status_error};
use super::lifecycle::ensure_not_cancelled;
use super::process::{
    mihomo_home_argument, reap_unmanaged_child, remove_controlled_environment, spawn_process_owner,
    write_bootstrap,
};
use super::snapshot::{
    ManagedCoreSession, advance_generation, clear_managed_session_for,
    publish_runtime_snapshot,
};
use super::types::{
    CoreAvailability, CoreError, CoreIdentity, RuntimeSnapshot, SupervisorStatus,
};
use super::update::sync_probe_group_selection;

struct SpawnedBootstrap {
    process: Arc<ProcessOwner>,
    identity: Arc<CoreIdentity>,
    core_executable: Arc<Path>,
    core_generation: u64,
}

pub(super) async fn run_candidate(
    root: &Path,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    ensure_not_cancelled(operation)?;
    let core = find_core(root)?.ok_or(CoreError::CoreMissing)?;
    run_candidate_with_executable(core, candidate, operation, deadline).await
}

async fn spawn_core_process(
    core: PathBuf,
    candidate: &config_merge::RuntimeCandidate,
) -> Result<(tokio::process::Child, Arc<Path>, u32), CoreError> {
    let core_executable: Arc<Path> = Arc::from(
        std::fs::canonicalize(&core)
            .map_err(|error| CoreError::Io("解析 Clash 核心实际路径失败".into(), error))?,
    );
    let mut command = tokio::process::Command::new(core_executable.as_ref());
    command
        .arg("-d")
        .arg(mihomo_home_argument(candidate.runtime_dir()))
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    remove_controlled_environment(&mut command);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.as_std_mut().creation_flags(0x0800_0000);
    }
    let mut child = command.spawn().map_err(CoreError::Spawn)?;
    let Some(pid) = child.id() else {
        let error = CoreError::Spawn(std::io::Error::other("读取核心进程标识失败"));
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(error);
    };
    Ok((child, core_executable, pid))
}

async fn take_child_stdin(
    child: &mut tokio::process::Child,
) -> Result<tokio::process::ChildStdin, CoreError> {
    if let Some(stdin) = child.stdin.take() {
        Ok(stdin)
    } else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        Err(CoreError::Stream("核心标准输入管道不可用".into()))
    }
}

async fn setup_bootstrapped_child(
    core: PathBuf,
    candidate: &config_merge::RuntimeCandidate,
    operation: &Arc<StartOperation>,
) -> Result<(tokio::process::ChildStdin, SpawnedBootstrap), CoreError> {
    let (mut child, core_executable, pid) = spawn_core_process(core, candidate).await?;
    let core_generation = advance_generation();
    let identity = Arc::new(CoreIdentity {
        core_generation,
        pid,
        alive: Arc::new(AtomicBool::new(true)),
    });
    let stdin = take_child_stdin(&mut child).await?;
    let process_guard = match vague_platform::ProcessJobGuard::attach(&child) {
        Ok(guard) => guard,
        Err(error) => {
            let cleanup_error = reap_unmanaged_child(&mut child).await;
            return Err(cleanup_error.unwrap_or_else(|| CoreError::ProcessGuard(error.to_string())));
        }
    };
    let process = spawn_process_owner(child, process_guard, identity.clone(), operation);
    Ok((
        stdin,
        SpawnedBootstrap {
            process,
            identity,
            core_executable,
            core_generation,
        },
    ))
}

async fn poll_version_until_ready(
    controller: &ControllerClient,
    operation: &StartOperation,
    process: &ProcessOwner,
    deadline: tokio::time::Instant,
) -> Result<String, CoreError> {
    await_startup_step(
        operation,
        process,
        deadline,
        "等待控制 API version 超过启动预算",
        async {
            loop {
                let attempt_timeout = remaining_budget(deadline)?.min(Duration::from_secs(2));
                match controller.get_version(attempt_timeout).await {
                    Ok(version) => {
                        if !version.meta || version.version.trim().is_empty() {
                            return Err(CoreError::Controller(
                                "/version 未返回有效 Meta 版本".into(),
                            ));
                        }
                        return Ok(version.version);
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        },
    )
    .await
}

fn build_ready_snapshot_and_session(
    boot: &SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
) -> (Arc<RuntimeSnapshot>, ManagedCoreSession) {
    let snapshot = Arc::new(RuntimeSnapshot {
        identity: boot.identity.clone(),
        core_executable: boot.core_executable.clone(),
        core_generation: boot.core_generation,
        config_version: 1,
        availability: CoreAvailability::Ready,
        listener: candidate.listener().clone(),
        controller,
        candidate,
    });
    let session = ManagedCoreSession {
        process: boot.process.clone(),
        identity: boot.identity.clone(),
    };
    (snapshot, session)
}

async fn verify_alive_and_build_snapshot(
    boot: &SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(Arc<RuntimeSnapshot>, ManagedCoreSession), CoreError> {
    let _version =
        poll_version_until_ready(&controller, operation, &boot.process, deadline).await?;
    let sync_budget = remaining_budget(deadline)
        .map_or(Duration::ZERO, |rem| rem.saturating_sub(Duration::from_millis(200)).min(Duration::from_secs(2)));
    sync_probe_group_selection(&controller, &candidate, sync_budget).await;
    let status = boot.process.current_status();
    if tokio::time::Instant::now() >= deadline {
        return Err(CoreError::ReadyTimeout("最终核心就绪核对超过启动预算".into()));
    }
    if status != SupervisorStatus::Alive || !boot.identity.is_alive() {
        return Err(process_status_error(status));
    }
    Ok(build_ready_snapshot_and_session(
        boot, controller, candidate,
    ))
}

async fn publish_and_start_stream(
    boot: &SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    let (snapshot, session) =
        verify_alive_and_build_snapshot(boot, controller, candidate.clone(), operation, deadline)
            .await?;
    let mut rule_commit = RuleYamlCommit::write(&candidate)?;
    let lease_for_stream = super::types::ControllerSnapshot(snapshot.clone());
    commit_ready_session(operation, session, snapshot)?;
    if !boot.identity.is_alive() {
        return Err(boot.process.completed_status_error());
    }
    rule_commit.commit();
    crate::log::info(format_args!("Clash 核心启动成功"));
    crate::event::publish_core_state(true, boot.core_generation, 1);
    crate::runtime::spawn_task(async move {
        crate::clash::stream::start_for_snapshot(lease_for_stream).await;
    });
    Ok(())
}

async fn fail_candidate<T>(process: &ProcessOwner, error: CoreError) -> Result<T, CoreError> {
    let _ = publish_runtime_snapshot(None);
    process.identity.mark_dead();
    process.cancel.send_replace(true);
    let _ = crate::clash::stream::reset_generation(process.identity.core_generation).await;
    let result = process.stop_and_join().await;
    clear_managed_session_for(&process.identity);
    match result {
        Ok(()) => Err(error),
        Err(cleanup_error) => Err(CoreError::Cleanup(format!(
            "{error}；同时回收核心失败：{cleanup_error}"
        ))),
    }
}

pub(super) async fn run_candidate_with_executable(
    core: PathBuf,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    remaining_budget(deadline)?;
    let controller = Arc::new(ControllerClient::new(
        candidate.controller().address(),
        candidate.controller().secret().clone(),
    ));
    let (stdin, boot) = setup_bootstrapped_child(core, &candidate, operation).await?;
    let startup = async {
        await_startup_step(
            operation,
            &boot.process,
            deadline,
            "写入核心配置超过启动预算",
            async {
                write_bootstrap(stdin, candidate.yaml().as_bytes())
                    .await
                    .map_err(|error| CoreError::Io("写入内存核心配置失败".into(), error))
            },
        )
        .await?;
        publish_and_start_stream(&boot, controller, candidate, operation, deadline).await
    }
    .await;
    if let Err(error) = startup {
        return fail_candidate(&boot.process, error).await;
    }
    Ok(())
}
