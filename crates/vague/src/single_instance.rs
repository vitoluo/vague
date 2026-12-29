use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use interprocess::local_socket::GenericFilePath;
#[cfg(windows)]
use interprocess::local_socket::GenericNamespaced;
use interprocess::local_socket::tokio::{Listener as LocalSocketListener, Stream as LocalSocketStream};
use interprocess::local_socket::traits::tokio::{Listener as _, Stream as _};
use interprocess::local_socket::{ListenerOptions, Name};
#[cfg(unix)]
use interprocess::local_socket::ToFsName;
#[cfg(windows)]
use interprocess::local_socket::ToNsName;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::consts::DATA_DIR;

const LOCK_FILE_NAME: &str = "vague-instance.lock";
const UNIX_SOCK_FILE_NAME: &str = "vague-instance.sock";
const MAX_UNIX_SOCKET_BYTES: usize = 96;
const ACTIVATE_TIMEOUT: Duration = Duration::from_secs(1);
const ACTIVATE_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);
const SHOW_COMMAND: &str = "SHOW";
const OK_RESPONSE: &[u8] = b"OK\n";

/// 单实例仲裁结果。
pub(crate) enum SingleInstanceOutcome {
    Primary(Option<Box<SingleInstanceGuard>>),
    ActivatedExisting,
}

/// 主实例尚未进入事件循环前持有的文件锁与本地通信端点守卫。
/// 字段顺序严格保证析构顺序：先释放监听器（自动回收 Unix socket），最后释放进程锁。
pub(crate) struct SingleInstanceGuard {
    listener: LocalSocketListener,
    lock_file: File,
}

/// 单实例监听运行态句柄；退出时停机清理监听与文件锁。
pub(crate) struct SingleInstanceHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    _lock_file: File,
}

impl SingleInstanceHandle {
    /// 先通知监听任务停机并等待端点释放，再释放进程文件锁。
    pub(crate) async fn shutdown(mut self) {
        let _ = self.stop_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SingleInstanceHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// 应用生命周期中的单实例状态槽位。
pub(crate) enum SingleInstanceSlot {
    Guard(SingleInstanceGuard),
    Running(SingleInstanceHandle),
}

#[derive(Clone)]
struct EndpointSpec {
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(unix)]
    socket_path: PathBuf,
}

impl EndpointSpec {
    fn for_root(root: &Path) -> Self {
        #[cfg(windows)]
        {
            let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            let normalized = canonical.to_string_lossy().to_ascii_lowercase();
            let hash = fnv1a64(normalized.as_bytes());
            Self {
                pipe_name: format!("vague-instance-{hash:016x}"),
            }
        }
        #[cfg(unix)]
        {
            Self {
                socket_path: resolve_unix_socket_path(root),
            }
        }
    }

    fn to_name(&self) -> io::Result<Name<'_>> {
        #[cfg(windows)]
        {
            self.pipe_name.as_str().to_ns_name::<GenericNamespaced>()
        }
        #[cfg(unix)]
        {
            self.socket_path.as_path().to_fs_name::<GenericFilePath>()
        }
    }

    fn unix_path(&self) -> Option<&Path> {
        #[cfg(unix)]
        {
            Some(self.socket_path.as_path())
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "仅 Unix 平台使用本地 socket 路径与清理函数")
)]
fn resolve_unix_socket_path(root: &Path) -> PathBuf {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR");
    resolve_unix_socket_path_with(root, xdg.as_deref(), &std::env::temp_dir())
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "仅 Unix 平台使用本地 socket 路径与清理函数")
)]
fn resolve_unix_socket_path_with(
    root: &Path,
    xdg_runtime_dir: Option<&OsStr>,
    temp_dir: &Path,
) -> PathBuf {
    let direct = root.join(DATA_DIR).join(UNIX_SOCK_FILE_NAME);
    if path_byte_len(&direct) <= MAX_UNIX_SOCKET_BYTES {
        return direct;
    }
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let hash = fnv1a64(canonical.as_os_str().as_encoded_bytes());
    let hashed_name = format!("vague-{hash:016x}.sock");
    if let Some(dir) = xdg_runtime_dir.filter(|dir| !dir.is_empty()) {
        let candidate = PathBuf::from(dir).join(&hashed_name);
        if path_byte_len(&candidate) <= MAX_UNIX_SOCKET_BYTES {
            return candidate;
        }
    }
    let temp_candidate = temp_dir.join(&hashed_name);
    if path_byte_len(&temp_candidate) <= MAX_UNIX_SOCKET_BYTES {
        return temp_candidate;
    }
    PathBuf::from("/tmp").join(hashed_name)
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "仅 Unix 平台使用本地 socket 路径与清理函数")
)]
fn path_byte_len(path: &Path) -> usize {
    path.as_os_str().as_encoded_bytes().len()
}

fn cleanup_unix_socket(path: Option<&Path>) -> io::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// 在 Release 构建执行单实例互斥与重复启动唤起；Debug 构建直接放行多开。
pub(crate) fn acquire_or_activate(root: &Path) -> Result<SingleInstanceOutcome, anyhow::Error> {
    if cfg!(debug_assertions) {
        return Ok(SingleInstanceOutcome::Primary(None));
    }
    crate::runtime::block(acquire_or_activate_async(true, root))
}

/// 可参数化控制是否启用单实例的异步仲裁入口（供主启动与集成测试复用）。
pub(crate) async fn acquire_or_activate_async(
    enabled: bool,
    root: &Path,
) -> Result<SingleInstanceOutcome, anyhow::Error> {
    if !enabled {
        return Ok(SingleInstanceOutcome::Primary(None));
    }
    let data_dir = root.join(DATA_DIR);
    fs::create_dir_all(&data_dir)?;
    let lock_path = data_dir.join(LOCK_FILE_NAME);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => bind_primary_guard(root, file),
        Err(TryLockError::WouldBlock) => {
            drop(file);
            activate_existing_instance(root).await;
            Ok(SingleInstanceOutcome::ActivatedExisting)
        }
        Err(TryLockError::Error(error)) => {
            crate::log::error(format_args!(
                "获取单实例文件锁失败（{}）：{error}",
                lock_path.display()
            ));
            Err(anyhow::anyhow!(
                "获取单实例文件锁失败（{}）：{error}",
                lock_path.display()
            ))
        }
    }
}

fn bind_primary_guard(root: &Path, lock_file: File) -> Result<SingleInstanceOutcome, anyhow::Error> {
    let spec = EndpointSpec::for_root(root);
    if let Err(error) = cleanup_unix_socket(spec.unix_path()) {
        crate::log::error(format_args!(
            "清理遗留单实例通信端点失败（{}）：{error}",
            spec.unix_path().map_or("", |p| p.to_str().unwrap_or(""))
        ));
        return Err(error.into());
    }
    let name = spec.to_name()?;
    let listener = ListenerOptions::new()
        .name(name)
        .reclaim_name(true)
        .create_tokio()?;
    let guard = SingleInstanceGuard {
        listener,
        lock_file,
    };
    Ok(SingleInstanceOutcome::Primary(Some(Box::new(guard))))
}

async fn activate_existing_instance(root: &Path) {
    vague_platform::allow_foreground_activation();
    let spec = EndpointSpec::for_root(root);
    match activate_existing_async(&spec, ACTIVATE_TIMEOUT).await {
        Ok(()) => crate::log::info(format_args!("检测到应用已在运行，已发送窗口唤起请求")),
        Err(error) => crate::log::error(format_args!(
            "检测到应用已在运行，但唤醒主窗口失败：{error}"
        )),
    }
}

async fn activate_existing_async(spec: &EndpointSpec, budget: Duration) -> io::Result<()> {
    let deadline = Instant::now() + budget;
    timeout(budget, async {
        let mut stream = connect_with_retry(spec, deadline).await?;
        stream.write_all(b"SHOW\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        if line.trim() == "OK" {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("单实例唤起响应异常：{:?}", line.trim()),
            ))
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "等待已运行实例响应超时"))?
}

async fn connect_with_retry(spec: &EndpointSpec, deadline: Instant) -> io::Result<LocalSocketStream> {
    loop {
        let name = spec.to_name()?;
        match LocalSocketStream::connect(name).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                sleep(ACTIVATE_RETRY_INTERVAL).await;
            }
        }
    }
}

/// 启动主实例后台监听，并在收到 `SHOW\n` 后执行唤醒回调。
pub(crate) fn start_listener_with(
    guard: SingleInstanceGuard,
    on_activate: impl Fn() + Send + Sync + 'static,
) -> SingleInstanceHandle {
    let SingleInstanceGuard {
        listener,
        lock_file,
    } = guard;
    let (stop_tx, stop_rx) = watch::channel(false);
    let callback: Arc<dyn Fn() + Send + Sync + 'static> = Arc::new(on_activate);
    let task = crate::runtime::spawn_task(async move {
        run_listener_loop(listener, stop_rx, callback).await;
    });
    SingleInstanceHandle {
        stop_tx,
        task: Some(task),
        _lock_file: lock_file,
    }
}

async fn run_listener_loop(
    listener: LocalSocketListener,
    mut stop_rx: watch::Receiver<bool>,
    on_activate: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop_rx.wait_for(|stopped| *stopped) => break,
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let callback = Arc::clone(&on_activate);
                    connections.spawn(handle_activation_stream(stream, callback));
                }
                Err(error) => {
                    crate::log::error(format_args!("单实例监听接收连接失败：{error}"));
                    break;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    drop(listener);
}

async fn handle_activation_stream(
    mut stream: LocalSocketStream,
    on_activate: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    let result = timeout(CLIENT_IO_TIMEOUT, async {
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            reader.read_line(&mut line).await?;
        }
        if line.trim() == SHOW_COMMAND {
            stream.write_all(OK_RESPONSE).await?;
            stream.flush().await?;
            on_activate();
            crate::log::info(format_args!("收到重复启动唤醒请求，已激活主窗口"));
        }
        io::Result::Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => crate::log::error(format_args!("处理重复启动唤醒请求失败：{error}")),
        Err(_) => crate::log::error(format_args!("处理重复启动唤醒请求超时")),
    }
}

#[cfg(test)]
#[path = "single_instance_test.rs"]
mod tests;
