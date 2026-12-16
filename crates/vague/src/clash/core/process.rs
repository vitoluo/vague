use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::super::config_merge;
use super::guards::{ProcessOwner, StartOperation, child_wait_status};
use super::snapshot::withdraw_identity_snapshot;
use super::types::{
    ControllerBindReceipt, CoreError, CoreIdentity, ListenerReceipt, OutputEvent, RECEIPT_LINE_LIMIT,
    SupervisorStatus,
};

pub(super) struct ReceiptTarget {
    pub(super) expected_name: String,
    pub(super) expected_endpoint: std::net::SocketAddr,
    pub(super) controller_endpoint: std::net::SocketAddr,
    pub(super) core_generation: u64,
    pub(super) inbound_generation: u64,
    pub(super) sender: tokio::sync::mpsc::Sender<OutputEvent>,
}

pub(super) fn remove_controlled_environment(command: &mut tokio::process::Command) {
    for key in [
        "CLASH_HOME_DIR",
        "CLASH_CONFIG_FILE",
        "CLASH_CONFIG_STRING",
        "CLASH_AGE_SECRET_KEY",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK",
        "CLASH_OVERRIDE_SECRET",
        "CLASH_OVERRIDE_EXTERNAL_UI_DIR",
        "CLASH_POST_UP",
        "CLASH_POST_DOWN",
    ] {
        command.env_remove(key);
    }
}

fn process_output_chunk(
    bytes: &[u8],
    line: &mut Vec<u8>,
    overlong: &mut bool,
    target: &ReceiptTarget,
) {
    for byte in bytes {
        if *byte == b'\n' {
            if !*overlong {
                emit_process_receipts(line, target);
            }
            line.clear();
            *overlong = false;
        } else if !*overlong && line.len() < RECEIPT_LINE_LIMIT {
            line.push(*byte);
        } else {
            line.clear();
            *overlong = true;
        }
    }
}

pub(super) async fn drain_child_output<R>(
    mut reader: R,
    listener: Arc<config_merge::ControlledListener>,
    controller_endpoint: std::net::SocketAddr,
    core_generation: u64,
    inbound_generation: u64,
    sender: tokio::sync::mpsc::Sender<OutputEvent>,
    output_failed: tokio::sync::watch::Sender<bool>,
) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let target = ReceiptTarget {
        expected_name: listener.name().to_owned(),
        expected_endpoint: listener.endpoint(),
        controller_endpoint,
        core_generation,
        inbound_generation,
        sender,
    };
    let mut chunk = [0_u8; 2048];
    let mut line = Vec::with_capacity(256);
    let mut overlong = false;
    loop {
        let count = match reader.read(&mut chunk).await {
            Ok(count) => count,
            Err(_) => {
                output_failed.send_replace(true);
                return Err("读取核心启动输出失败".into());
            }
        };
        if count == 0 {
            if !overlong {
                emit_process_receipts(&line, &target);
            }
            return Ok(());
        }
        process_output_chunk(&chunk[..count], &mut line, &mut overlong, &target);
    }
}

fn emit_process_receipts(line: &[u8], target: &ReceiptTarget) {
    let line = String::from_utf8_lossy(line);
    if line.contains("level=info")
        && contains_exact_token(&line, &target.expected_name)
        && contains_exact_socket_addr(&line, target.expected_endpoint)
        && line.contains("ShadowSocks")
    {
        let _ = target.sender.try_send(OutputEvent::Listener(ListenerReceipt {
            core_generation: target.core_generation,
            inbound_generation: target.inbound_generation,
            listener_name: target.expected_name.clone(),
            endpoint: target.expected_endpoint,
        }));
    }
    if line.contains("level=info")
        && controller_listen_address(&line)
            .is_some_and(|observed| observed == target.controller_endpoint)
    {
        let _ = target.sender.try_send(OutputEvent::Controller(ControllerBindReceipt {
            core_generation: target.core_generation,
            endpoint: target.controller_endpoint,
        }));
    }
}

fn contains_exact_token(line: &str, token: &str) -> bool {
    line.match_indices(token).any(|(start, _)| {
        let end = start + token.len();
        let left_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(|character| !character.is_ascii_alphanumeric());
        let right_ok = line[end..]
            .chars()
            .next()
            .is_none_or(|character| !character.is_ascii_alphanumeric());
        left_ok && right_ok
    })
}

fn contains_exact_socket_addr(line: &str, expected: std::net::SocketAddr) -> bool {
    let token = expected.to_string();
    line.match_indices(&token).any(|(start, _)| {
        let end = start + token.len();
        let address_character = |character: char| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | ':' | '[' | ']')
        };
        let left_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(|character| !address_character(character));
        let right_ok = line[end..]
            .chars()
            .next()
            .is_none_or(|character| !address_character(character));
        left_ok && right_ok
    })
}

fn controller_listen_address(line: &str) -> Option<std::net::SocketAddr> {
    let marker = "RESTful API listening at:";
    let offset = line.find(marker)? + marker.len();
    let address = line[offset..].trim_start();
    let end = address
        .find(|character: char| character.is_whitespace() || matches!(character, '"' | ',' | ')'))
        .unwrap_or(address.len());
    address[..end].parse().ok()
}

fn handle_child_exit_status(
    exit: std::io::Result<std::process::ExitStatus>,
    identity: &Arc<CoreIdentity>,
    status: &tokio::sync::watch::Sender<SupervisorStatus>,
    errors: &mut Vec<String>,
) {
    let current = match exit {
        Ok(exit) => SupervisorStatus::Exited(exit.code()),
        Err(error) => {
            if !matches!(
                error.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound
            ) {
                errors.push(format!("回收核心进程失败：{error}"));
            }
            SupervisorStatus::CheckError
        }
    };
    status.send_replace(current);
    identity.mark_dead();
    withdraw_identity_snapshot(identity);
    if current == SupervisorStatus::CheckError {
        errors.push("读取核心退出状态失败".to_string());
    }
}

async fn wait_for_child_or_cancel(
    child: &mut tokio::process::Child,
    identity: &Arc<CoreIdentity>,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    checks: &mut tokio::sync::mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<SupervisorStatus>>,
    status: &tokio::sync::watch::Sender<SupervisorStatus>,
    errors: &mut Vec<String>,
) -> (bool, bool) {
    let mut cancelled = *cancel.borrow();
    let mut exited = false;
    let mut checks_closed = false;

    while !cancelled {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    cancelled = true;
                }
            }
            exit = child.wait() => {
                handle_child_exit_status(exit, identity, status, errors);
                exited = true;
                break;
            }
            request = checks.recv(), if !checks_closed => {
                match request {
                    Some(reply) => { let _ = reply.send(SupervisorStatus::Alive); }
                    None => checks_closed = true,
                }
            }
        }
    }
    (cancelled, exited)
}

async fn terminate_cancelled_child(
    child: &mut tokio::process::Child,
    guard: &vague_platform::ProcessJobGuard,
    status: &tokio::sync::watch::Sender<SupervisorStatus>,
    errors: &mut Vec<String>,
) {
    if let Err(error) = guard.terminate()
        && child.try_wait().ok().flatten().is_none()
    {
        errors.push(format!("终止核心进程树失败：{error}"));
    }
    if let Err(error) = child.start_kill()
        && !matches!(
            error.kind(),
            std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound
        )
    {
        errors.push(format!("终止核心进程失败：{error}"));
    }
    match child.wait().await {
        Ok(exit) => {
            // 先拷贝当前状态并释放 watch 读借用，再调用 send_replace 获取写锁，避免同一线程读锁未释放导致自死锁。
            let final_status = child_wait_status(*status.borrow(), exit.code());
            status.send_replace(final_status);
        }
        Err(error) => {
            status.send_replace(SupervisorStatus::CheckError);
            if !matches!(
                error.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound
            ) {
                errors.push(format!("回收核心进程失败：{error}"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn supervise_child(
    mut child: tokio::process::Child,
    guard: vague_platform::ProcessJobGuard,
    identity: Arc<CoreIdentity>,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    mut checks: tokio::sync::mpsc::UnboundedReceiver<
        tokio::sync::oneshot::Sender<SupervisorStatus>,
    >,
    stdout: tokio::task::JoinHandle<Result<(), String>>,
    stderr: tokio::task::JoinHandle<Result<(), String>>,
    status: tokio::sync::watch::Sender<SupervisorStatus>,
    finished: tokio::sync::watch::Sender<bool>,
) -> Result<(), String> {
    let mut errors = Vec::new();
    let (cancelled, exited) = wait_for_child_or_cancel(
        &mut child,
        &identity,
        &mut cancel,
        &mut checks,
        &status,
        &mut errors,
    )
    .await;

    identity.mark_dead();
    if cancelled {
        terminate_cancelled_child(&mut child, &guard, &status, &mut errors).await;
    } else if exited {
        // Job 关闭可清理核心遗留的子进程和仍持有的输出管道。
        let _ = guard.terminate();
    }
    #[cfg(target_os = "windows")]
    drop(guard);

    for (name, result) in [("stdout", stdout.await), ("stderr", stderr.await)] {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(error),
            Err(error) => errors.push(format!("等待核心 {name} drainer 失败：{error}")),
        }
    }

    identity.mark_dead();
    withdraw_identity_snapshot(&identity);
    let _ = crate::clash::stream::reset_generation(identity.core_generation).await;
    crate::event::publish_core_state(false, identity.core_generation, 0);
    finished.send_replace(true);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

pub(super) fn spawn_process_owner(
    child: tokio::process::Child,
    guard: vague_platform::ProcessJobGuard,
    identity: Arc<CoreIdentity>,
    operation: &StartOperation,
    stdout: tokio::task::JoinHandle<Result<(), String>>,
    stderr: tokio::task::JoinHandle<Result<(), String>>,
) -> Arc<ProcessOwner> {
    let (finished_tx, finished_rx) = tokio::sync::watch::channel(false);
    let (status_tx, status_rx) = tokio::sync::watch::channel(SupervisorStatus::Alive);
    let (checks_tx, checks_rx) = tokio::sync::mpsc::unbounded_channel();
    let join = crate::runtime::spawn_task(supervise_child(
        child,
        guard,
        identity.clone(),
        operation.cancel.subscribe(),
        checks_rx,
        stdout,
        stderr,
        status_tx,
        finished_tx,
    ));
    let owner = Arc::new(ProcessOwner {
        identity,
        cancel: operation.cancel.clone(),
        finished: finished_rx,
        status: status_rx,
        checks: checks_tx,
        join: tokio::sync::Mutex::new(Some(join)),
    });
    if let Ok(mut current) = operation.process_owner.lock() {
        *current = Some(owner.clone());
    }
    operation.process_owner_ready.notify_one();
    owner
}

// Mihomo 在 Windows 按路径卷比较安全目录；将 canonicalize 的 verbatim 前缀改成等价常规绝对路径传入。
pub(super) fn mihomo_home_argument(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

        let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
        let extended_prefix = "\\\\?\\".encode_utf16().collect::<Vec<_>>();
        let Some(rest) = wide.strip_prefix(extended_prefix.as_slice()) else {
            return path.to_path_buf();
        };

        let unc_prefix = "UNC\\".encode_utf16().collect::<Vec<_>>();
        let ordinary = if let Some(unc) = rest.strip_prefix(unc_prefix.as_slice()) {
            let mut ordinary = "\\\\".encode_utf16().collect::<Vec<_>>();
            ordinary.extend_from_slice(unc);
            ordinary
        } else if rest.len() >= 3
            && matches!(rest[0], 65..=90 | 97..=122)
            && rest[1] == b':' as u16
            && matches!(rest[2], value if value == b'\\' as u16 || value == b'/' as u16)
        {
            rest.to_vec()
        } else {
            return path.to_path_buf();
        };
        let ordinary = PathBuf::from(OsString::from_wide(&ordinary));
        if ordinary.is_absolute() {
            ordinary
        } else {
            path.to_path_buf()
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

pub(super) async fn reap_unmanaged_child(
    child: &mut tokio::process::Child,
    stdout: tokio::task::JoinHandle<Result<(), String>>,
    stderr: tokio::task::JoinHandle<Result<(), String>>,
) -> Option<CoreError> {
    let mut errors = Vec::new();
    if let Err(error) = child.start_kill()
        && !matches!(
            error.kind(),
            std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound
        )
    {
        errors.push(format!("终止核心进程失败：{error}"));
    }
    if let Err(error) = child.wait().await {
        errors.push(format!("回收核心进程失败：{error}"));
    }
    for join in [stdout, stderr] {
        match join.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(error),
            Err(error) => errors.push(format!("等待核心输出 drainer 失败：{error}")),
        }
    }
    (!errors.is_empty()).then(|| CoreError::Cleanup(errors.join("；")))
}

pub(super) async fn write_bootstrap<W>(mut stdin: W, payload: &[u8]) -> Result<(), std::io::Error>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    stdin.write_all(payload).await?;
    drop(stdin);
    Ok(())
}
