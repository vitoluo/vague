use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::guards::{ProcessOwner, StartOperation, child_wait_status};
use super::snapshot::withdraw_identity_snapshot;
use super::types::{CoreError, CoreIdentity, SupervisorStatus};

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

fn handle_child_exit_status(
    exit: std::io::Result<std::process::ExitStatus>,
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
            } else {
                errors.push("读取核心退出状态失败".to_string());
            }
            SupervisorStatus::CheckError
        }
    };
    status.send_replace(current);
}

async fn wait_for_child_or_cancel(
    child: &mut tokio::process::Child,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    status: &tokio::sync::watch::Sender<SupervisorStatus>,
    errors: &mut Vec<String>,
) -> (bool, bool) {
    let mut cancelled = *cancel.borrow();
    let mut exited = false;

    while !cancelled {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    cancelled = true;
                }
            }
            exit = child.wait() => {
                handle_child_exit_status(exit, status, errors);
                exited = true;
                break;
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

async fn supervise_child(
    mut child: tokio::process::Child,
    guard: vague_platform::ProcessJobGuard,
    identity: Arc<CoreIdentity>,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    status: tokio::sync::watch::Sender<SupervisorStatus>,
    finished: tokio::sync::watch::Sender<bool>,
) -> Result<(), String> {
    let mut errors = Vec::new();
    let (cancelled, exited) =
        wait_for_child_or_cancel(&mut child, &mut cancel, &status, &mut errors).await;

    identity.mark_dead();
    if cancelled {
        terminate_cancelled_child(&mut child, &guard, &status, &mut errors).await;
    } else if exited {
        // Job 关闭可清理核心遗留的子进程。
        let _ = guard.terminate();
    }
    #[cfg(target_os = "windows")]
    drop(guard);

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
) -> Arc<ProcessOwner> {
    let (finished_tx, finished_rx) = tokio::sync::watch::channel(false);
    let (status_tx, status_rx) = tokio::sync::watch::channel(SupervisorStatus::Alive);
    let join = crate::runtime::spawn_task(supervise_child(
        child,
        guard,
        identity.clone(),
        operation.cancel.subscribe(),
        status_tx,
        finished_tx,
    ));
    let owner = Arc::new(ProcessOwner {
        identity,
        cancel: operation.cancel.clone(),
        finished: finished_rx,
        status: status_rx,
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
        } else if let &[drive, colon, sep, ..] = rest
            && matches!(drive, 65..=90 | 97..=122)
            && colon == b':' as u16
            && matches!(sep, value if value == b'\\' as u16 || value == b'/' as u16)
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

pub(super) async fn reap_unmanaged_child(child: &mut tokio::process::Child) -> Option<CoreError> {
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
    (!errors.is_empty()).then(|| CoreError::Cleanup(errors.join("；")))
}

pub(super) async fn write_bootstrap<W>(mut stdin: W, payload: &[u8]) -> Result<(), std::io::Error>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    stdin.write_all(payload).await
}
