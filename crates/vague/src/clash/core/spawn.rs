use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::api::ControllerClient;
use super::super::config_merge;
use super::bootstrap::{
    RuleYamlCommit, await_startup_step, commit_ready_session, remaining_budget,
    startup_phase_error, wait_for_bootstrap_receipts,
};
use super::discovery::find_core;
use super::guards::{ProcessOwner, StartOperation, process_status_error};
use super::lifecycle::ensure_not_cancelled;
use super::process::{
    drain_child_output, mihomo_home_argument, reap_unmanaged_child, remove_controlled_environment,
    spawn_process_owner, write_bootstrap,
};
use super::snapshot::{
    ManagedCoreSession, STOP_REQUESTS, advance_generation, clear_managed_session_for,
    publish_runtime_snapshot, withdraw_identity_snapshot,
};
use super::types::{
    ControllerBindReceipt, CoreAvailability, CoreError, CoreIdentity, ListenerReceipt, OutputEvent,
    RuntimeSnapshot, SupervisorStatus,
};
use super::update::{sync_probe_group_selection, verify_general_config};

struct SpawnedBootstrap {
    process: Arc<ProcessOwner>,
    identity: Arc<CoreIdentity>,
    core_executable: Arc<PathBuf>,
    core_generation: u64,
    inbound_generation: u64,
    output_rx: tokio::sync::mpsc::Receiver<OutputEvent>,
    output_failed_rx: tokio::sync::watch::Receiver<bool>,
}

type DrainerTasks = (
    tokio::task::JoinHandle<Result<(), String>>,
    tokio::task::JoinHandle<Result<(), String>>,
    tokio::sync::mpsc::Receiver<OutputEvent>,
    tokio::sync::watch::Receiver<bool>,
);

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

fn spawn_output_drainers(
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    candidate: &config_merge::RuntimeCandidate,
    core_generation: u64,
    inbound_generation: u64,
) -> DrainerTasks {
    let (output_tx, output_rx) = tokio::sync::mpsc::channel(16);
    let (output_failed_tx, output_failed_rx) = tokio::sync::watch::channel(false);
    let stdout_task = crate::runtime::spawn_task(drain_child_output(
        stdout,
        candidate.listener().clone(),
        candidate.controller().address(),
        core_generation,
        inbound_generation,
        output_tx.clone(),
        output_failed_tx.clone(),
    ));
    let stderr_task = crate::runtime::spawn_task(drain_child_output(
        stderr,
        candidate.listener().clone(),
        candidate.controller().address(),
        core_generation,
        inbound_generation,
        output_tx,
        output_failed_tx,
    ));
    (stdout_task, stderr_task, output_rx, output_failed_rx)
}

async fn spawn_core_process(
    core: PathBuf,
    candidate: &config_merge::RuntimeCandidate,
) -> Result<(tokio::process::Child, Arc<PathBuf>, u32), CoreError> {
    let core_executable = Arc::new(
        std::fs::canonicalize(&core)
            .map_err(|error| CoreError::Io("解析 Clash 核心实际路径失败".into(), error))?,
    );
    let mut command = tokio::process::Command::new(core_executable.as_path());
    command
        .arg("-d")
        .arg(mihomo_home_argument(candidate.runtime_dir()))
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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

async fn take_child_pipes(
    child: &mut tokio::process::Child,
) -> Result<
    (
        tokio::process::ChildStdin,
        tokio::process::ChildStdout,
        tokio::process::ChildStderr,
    ),
    CoreError,
> {
    let Some(stdin) = child.stdin.take() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(CoreError::Stream("核心 stdin 管道不可用".into()));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(CoreError::Stream("核心 stdout 管道不可用".into()));
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(CoreError::Stream("核心 stderr 管道不可用".into()));
    };
    Ok((stdin, stdout, stderr))
}

async fn setup_bootstrapped_child(
    core: PathBuf,
    candidate: &config_merge::RuntimeCandidate,
    operation: &Arc<StartOperation>,
) -> Result<(tokio::process::ChildStdin, SpawnedBootstrap), CoreError> {
    let (mut child, core_executable, pid) = spawn_core_process(core, candidate).await?;
    let core_generation = advance_generation();
    let inbound_generation = core_generation;
    let identity = Arc::new(CoreIdentity {
        core_generation,
        pid,
        alive: Arc::new(AtomicBool::new(true)),
    });
    let (stdin, stdout, stderr) = take_child_pipes(&mut child).await?;
    let (stdout_task, stderr_task, output_rx, output_failed_rx) =
        spawn_output_drainers(stdout, stderr, candidate, core_generation, inbound_generation);
    let process_guard = match vague_platform::ProcessJobGuard::attach(&child) {
        Ok(guard) => guard,
        Err(error) => {
            let cleanup_error = reap_unmanaged_child(&mut child, stdout_task, stderr_task).await;
            return Err(cleanup_error.unwrap_or_else(|| CoreError::ProcessGuard(error.to_string())));
        }
    };
    let process = spawn_process_owner(
        child,
        process_guard,
        identity.clone(),
        operation,
        stdout_task,
        stderr_task,
    );
    Ok((
        stdin,
        SpawnedBootstrap {
            process,
            identity,
            core_executable,
            core_generation,
            inbound_generation,
            output_rx,
            output_failed_rx,
        },
    ))
}

async fn write_candidate_bootstrap(
    stdin: tokio::process::ChildStdin,
    candidate: &config_merge::RuntimeCandidate,
    operation: &StartOperation,
    process: &ProcessOwner,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    ensure_not_cancelled(operation)?;
    let mut cancel = operation.cancel.subscribe();
    let mut finished = process.finished.clone();
    if *cancel.borrow() || STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        return Err(CoreError::Cancelled);
    }
    if *finished.borrow() {
        return Err(process.completed_status_error());
    }
    tokio::select! {
        biased;
        changed = cancel.changed() => { let _ = changed; Err(CoreError::Cancelled) }
        changed = finished.changed() => { let _ = changed; Err(process.completed_status_error()) }
        _ = tokio::time::sleep_until(deadline) => Err(CoreError::ReadyTimeout("写入核心配置超过启动预算".into())),
        result = write_bootstrap(stdin, candidate.bootstrap_yaml().as_bytes()) => {
            result.map_err(|error| CoreError::Io("写入内存核心配置失败".into(), error))
        }
    }?;
    ensure_not_cancelled(operation)
}

async fn verify_version_and_apply_yaml(
    controller: &ControllerClient,
    candidate: &config_merge::RuntimeCandidate,
    operation: &StartOperation,
    process: &ProcessOwner,
    output_failed_rx: &mut tokio::sync::watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> Result<String, CoreError> {
    let version = await_startup_step(
        operation,
        process,
        output_failed_rx,
        deadline,
        "等待控制 API version 超过启动预算",
        async {
            controller
                .get_version(remaining_budget(deadline)?)
                .await
                .map_err(|error| CoreError::Controller(error.to_string()))
        },
    )
    .await?;
    if !version.meta || version.version.trim().is_empty() {
        return Err(CoreError::Controller("/version 未返回有效 Meta 版本".into()));
    }
    await_startup_step(
        operation,
        process,
        output_failed_rx,
        deadline,
        "恢复最终核心配置超过启动预算",
        async {
            controller
                .put_config_payload(candidate.yaml(), remaining_budget(deadline)?)
                .await
                .map_err(|error| CoreError::Controller(error.to_string()))
        },
    )
    .await?;
    Ok(version.version)
}

async fn verify_controller_configs_and_probe(
    controller: &ControllerClient,
    candidate: &config_merge::RuntimeCandidate,
    operation: &StartOperation,
    process: &ProcessOwner,
    output_failed_rx: &mut tokio::sync::watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    let actual = await_startup_step(
        operation,
        process,
        output_failed_rx,
        deadline,
        "最终核心配置核验超过启动预算",
        async {
            controller
                .get_configs(remaining_budget(deadline)?)
                .await
                .map_err(|error| CoreError::Controller(error.to_string()))
        },
    )
    .await?;
    verify_general_config(candidate, &actual)?;
    let sync_budget = remaining_budget(deadline)
        .map(|rem| rem.saturating_sub(Duration::from_millis(200)).min(Duration::from_secs(2)))
        .unwrap_or(Duration::ZERO);
    sync_probe_group_selection(controller, candidate, sync_budget).await;
    Ok(())
}

fn build_ready_snapshot_and_session(
    boot: &SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &StartOperation,
    protocol_version: String,
    receipt: Arc<ListenerReceipt>,
    controller_receipt: Arc<ControllerBindReceipt>,
) -> (Arc<RuntimeSnapshot>, ManagedCoreSession) {
    let snapshot = Arc::new(RuntimeSnapshot {
        operation_id: operation.id,
        identity: boot.identity.clone(),
        core_executable: boot.core_executable.clone(),
        core_generation: boot.core_generation,
        inbound_generation: boot.inbound_generation,
        protocol_version: Arc::from(protocol_version),
        credential_version: 1,
        config_version: 1,
        availability: CoreAvailability::Ready,
        listener: candidate.listener().clone(),
        controller,
        candidate,
        receipt: Some(receipt),
        controller_receipt: Some(controller_receipt),
    });
    let session = ManagedCoreSession {
        process: boot.process.clone(),
        identity: boot.identity.clone(),
    };
    (snapshot, session)
}

async fn verify_alive_and_build_snapshot(
    boot: &mut SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(Arc<RuntimeSnapshot>, ManagedCoreSession), CoreError> {
    let (receipt, controller_receipt) = wait_for_bootstrap_receipts(
        &mut boot.output_rx,
        &mut boot.output_failed_rx,
        &candidate,
        boot.core_generation,
        boot.inbound_generation,
        deadline,
        operation,
        &boot.process,
    )
    .await?;
    let protocol_version = verify_version_and_apply_yaml(
        &controller,
        &candidate,
        operation,
        &boot.process,
        &mut boot.output_failed_rx,
        deadline,
    )
    .await?;
    verify_controller_configs_and_probe(
        &controller,
        &candidate,
        operation,
        &boot.process,
        &mut boot.output_failed_rx,
        deadline,
    )
    .await?;
    let status = await_startup_step(
        operation,
        &boot.process,
        &mut boot.output_failed_rx,
        deadline,
        "最终核心就绪核对超过启动预算",
        async { Ok(boot.process.check_status_until(deadline).await) },
    )
    .await?;
    if tokio::time::Instant::now() >= deadline {
        return Err(CoreError::ReadyTimeout("最终核心就绪核对超过启动预算".into()));
    }
    if status != SupervisorStatus::Alive || !boot.identity.is_alive() {
        return Err(process_status_error(status));
    }
    Ok(build_ready_snapshot_and_session(
        boot, controller, candidate, operation, protocol_version, receipt, controller_receipt,
    ))
}

async fn publish_and_start_stream(
    boot: &mut SpawnedBootstrap,
    controller: Arc<ControllerClient>,
    candidate: Arc<config_merge::RuntimeCandidate>,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
) -> Result<(), CoreError> {
    let (snapshot, session) =
        verify_alive_and_build_snapshot(boot, controller, candidate.clone(), operation, deadline)
            .await?;
    let mut rule_commit = RuleYamlCommit::write(&candidate)?;
    commit_ready_session(operation, session, snapshot, &boot.output_failed_rx)?;
    await_startup_step(
        operation,
        &boot.process,
        &mut boot.output_failed_rx,
        deadline,
        "启动核心数据流超过启动预算",
        async {
            crate::clash::stream::start()
                .await
                .map_err(|error| CoreError::Stream(error.to_string()))
        },
    )
    .await?;
    if let Some(error) = startup_phase_error(operation, &boot.process, &boot.output_failed_rx) {
        return Err(error);
    }
    if !boot.identity.is_alive() {
        return Err(boot.process.completed_status_error());
    }
    rule_commit.commit();
    crate::log::info(format_args!("Clash 核心启动成功"));
    crate::event::publish_core_state(true, boot.core_generation, 1);
    Ok(())
}

async fn fail_candidate<T>(process: &ProcessOwner, error: CoreError) -> Result<T, CoreError> {
    let _ = publish_runtime_snapshot(None);
    withdraw_identity_snapshot(&process.identity);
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
    ensure_not_cancelled(operation)?;
    remaining_budget(deadline)?;
    let controller = Arc::new(ControllerClient::new(
        candidate.controller().address(),
        candidate.controller().secret().clone(),
    ));
    let (stdin, mut boot) = setup_bootstrapped_child(core, &candidate, operation).await?;
    let startup = async {
        write_candidate_bootstrap(stdin, &candidate, operation, &boot.process, deadline).await?;
        publish_and_start_stream(&mut boot, controller, candidate, operation, deadline).await
    }
    .await;
    if let Err(error) = startup {
        return fail_candidate(&boot.process, error).await;
    }
    Ok(())
}
