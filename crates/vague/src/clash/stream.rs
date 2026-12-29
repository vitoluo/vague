use std::future::Future;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::sync::{mpsc, watch};

use super::api::{LogLine, MemorySnapshot};
use crate::event::CoreRevision;

type LogsChannel = (
    mpsc::Sender<LogUpdate>,
    std::sync::Mutex<Option<mpsc::Receiver<LogUpdate>>>,
);

const STOPPED_REVISION: CoreRevision = (0, 0);

static LOGS_CHANNEL: OnceLock<LogsChannel> = OnceLock::new();
static MEMORY_LATEST: OnceLock<RwLock<Option<MemoryUpdate>>> = OnceLock::new();
static STREAM_LIFECYCLE: OnceLock<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
    OnceLock::new();
static STREAM_REVISION: OnceLock<watch::Sender<CoreRevision>> = OnceLock::new();

const LOG_CHANNEL_CAPACITY: usize = 64;
const LOGS_PATH: &str = "/logs?level=debug&format=structured";
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct LogUpdate {
    pub core_generation: u64,
    pub config_version: u64,
    pub line: LogLine,
}

#[derive(Debug, Clone)]
pub struct MemoryUpdate {
    pub core_generation: u64,
    pub config_version: u64,
    pub snapshot: MemorySnapshot,
}

impl MemoryUpdate {
    fn revision(&self) -> CoreRevision {
        (self.core_generation, self.config_version)
    }
}

#[derive(Debug)]
pub enum StreamError {
    Lock(&'static str),
    ReceiverTaken,
    Core(String),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock(name) => write!(formatter, "流状态锁被污染：{name}"),
            Self::ReceiverTaken => write!(formatter, "连接流接收端已被取用"),
            Self::Core(error) => write!(formatter, "读取核心会话失败：{error}"),
        }
    }
}

impl std::error::Error for StreamError {}

fn logs_channel() -> &'static LogsChannel {
    LOGS_CHANNEL.get_or_init(|| {
        let (sender, receiver) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        (sender, std::sync::Mutex::new(Some(receiver)))
    })
}

fn memory_latest() -> &'static RwLock<Option<MemoryUpdate>> {
    MEMORY_LATEST.get_or_init(|| RwLock::new(None))
}

fn stream_lifecycle() -> &'static tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> {
    STREAM_LIFECYCLE.get_or_init(|| tokio::sync::Mutex::new(Vec::new()))
}

fn stream_revision_tx() -> &'static watch::Sender<CoreRevision> {
    STREAM_REVISION.get_or_init(|| watch::channel(STOPPED_REVISION).0)
}

async fn abort_and_join_stream_tasks(tasks: &mut Vec<tokio::task::JoinHandle<()>>) {
    for task in tasks.iter() {
        task.abort();
    }
    while let Some(task) = tasks.last_mut() {
        let _ = task.await;
        tasks.pop();
    }
}

fn update_memory(update: &MemoryUpdate) -> Result<bool, StreamError> {
    if !stream_is_current(update.revision()) {
        return Ok(false);
    }
    let mut latest = memory_latest()
        .write()
        .map_err(|_| StreamError::Lock("最新内存快照"))?;
    if !stream_is_current(update.revision()) {
        return Ok(false);
    }
    *latest = Some(update.clone());
    Ok(true)
}

fn stream_revision() -> CoreRevision {
    *stream_revision_tx().borrow()
}

fn stream_is_current(revision: CoreRevision) -> bool {
    revision != STOPPED_REVISION
        && super::core::is_revision_current(revision)
        && stream_revision() == revision
}

fn mark_stopped(revision: CoreRevision) {
    // 仅经 watch::Sender 无锁归零，避免在同步函数内尝试获取异步 lifecycle mutex。
    stream_revision_tx().send_if_modified(|current| {
        if *current == revision {
            *current = STOPPED_REVISION;
            true
        } else {
            false
        }
    });
}

fn endpoint(
    path: &str,
) -> Result<Option<(String, String, super::core::ControllerSnapshot)>, StreamError> {
    let Some(snapshot) = super::core::get_controller_snapshot()
        .map_err(|error| StreamError::Core(error.to_string()))?
    else {
        return Ok(None);
    };
    let client = snapshot.controller_client();
    Ok(Some((
        client.ws_url(path),
        client.authorization().to_owned(),
        snapshot,
    )))
}

#[allow(dead_code, reason = "保留流事件接口字段以对齐订阅契约与测试")]
pub fn logs_rx() -> Result<mpsc::Receiver<LogUpdate>, StreamError> {
    let (_, receiver) = logs_channel();
    receiver
        .lock()
        .map_err(|_| StreamError::Lock("日志接收端"))?
        .take()
        .ok_or(StreamError::ReceiverTaken)
}

pub fn latest_memory() -> Result<Option<MemorySnapshot>, StreamError> {
    let Some(snapshot) = super::core::get_controller_snapshot()
        .map_err(|error| StreamError::Core(error.to_string()))?
    else {
        return Ok(None);
    };
    let current_revision = (snapshot.core_generation(), snapshot.config_version());
    let latest = memory_latest()
        .read()
        .map_err(|_| StreamError::Lock("最新内存快照"))?
        .as_ref()
        .filter(|update| update.revision() == current_revision)
        .map(|update| update.snapshot.clone());
    Ok(latest)
}

async fn reset_matching(
    should_reset_tasks: impl FnOnce(CoreRevision) -> bool,
    should_clear_memory: impl FnOnce(&MemoryUpdate) -> bool,
) -> Result<(), StreamError> {
    let mut tasks = stream_lifecycle().lock().await;
    if should_reset_tasks(stream_revision()) {
        stream_revision_tx().send_replace(STOPPED_REVISION);
        abort_and_join_stream_tasks(&mut tasks).await;
    }
    let mut latest = memory_latest()
        .write()
        .map_err(|_| StreamError::Lock("最新内存快照"))?;
    if latest.as_ref().is_some_and(should_clear_memory) {
        *latest = None;
    }
    Ok(())
}

/// 使当前核心会话的流任务失效，并清除缓存的核心内存。
pub async fn reset() -> Result<(), StreamError> {
    reset_matching(|_| true, |_| true).await
}

/// 仅撤销指定核心代次的后台流，防止旧监督器误停新代流任务。
pub async fn reset_generation(generation: u64) -> Result<(), StreamError> {
    reset_matching(
        |(current_gen, _)| current_gen == generation,
        |update| update.core_generation == generation,
    )
    .await
}

/// 使指定配置修订的流任务失效并完成 join。
pub async fn reset_revision(revision: CoreRevision) {
    let _ = reset_matching(
        |current| current == revision,
        |update| update.revision() == revision,
    )
    .await;
}

/// 启动后台 Clash 数据流。核心启动后调用，不依赖页面是否打开。
#[cfg(test)]
pub async fn start() -> Result<(), StreamError> {
    let Some(snapshot) = super::core::get_controller_snapshot()
        .map_err(|error| StreamError::Core(error.to_string()))?
    else {
        return Ok(());
    };
    start_for_snapshot(snapshot).await;
    Ok(())
}

/// 针对指定已发布核心快照启动后台 Clash 数据流（持锁后复检快照是否仍为当前代次与版本）。
pub async fn start_for_snapshot(snapshot: super::core::ControllerSnapshot) {
    let mut current = stream_lifecycle().lock().await;
    if !snapshot.is_current() {
        return;
    }
    let revision = (snapshot.core_generation(), snapshot.config_version());
    if stream_is_current(revision) && !current.is_empty() {
        return;
    }

    let logs = logs_channel().0.clone();
    stream_revision_tx().send_replace(STOPPED_REVISION);
    abort_and_join_stream_tasks(&mut current).await;
    stream_revision_tx().send_replace(revision);
    *current = vec![
        crate::runtime::spawn_task(stream_loop(LOGS_PATH, revision, move |value| {
            let logs = logs.clone();
            async move {
                logs.send(LogUpdate {
                    core_generation: revision.0,
                    config_version: revision.1,
                    line: value,
                })
                .await
                .is_ok()
            }
        })),
        crate::runtime::spawn_task(stream_loop("/memory", revision, move |value| async move {
            let update = MemoryUpdate {
                core_generation: revision.0,
                config_version: revision.1,
                snapshot: value,
            };
            match update_memory(&update) {
                Ok(true) => true,
                Ok(false) => false,
                Err(error) => {
                    crate::log::error(format_args!("更新核心内存快照失败：{error}"));
                    false
                }
            }
        })),
    ];
}

async fn connect(
    path: &str,
    revision: CoreRevision,
) -> Result<Option<crate::network::websocket::JsonStream>, StreamError> {
    let Some((url, authorization, snapshot)) = endpoint(path)? else {
        return Ok(None);
    };
    if (snapshot.core_generation(), snapshot.config_version()) != revision {
        return Ok(None);
    }
    match crate::network::websocket::connect_json(&url, Some(&authorization)).await {
        Ok(stream) if snapshot.is_current() && stream_is_current(revision) => Ok(Some(stream)),
        Ok(_) => Ok(None),
        Err(error) => {
            crate::log::error(format_args!("WS {path} 连接失败: {error}"));
            Ok(None)
        }
    }
}

async fn stream_loop<T, F, Fut>(
    path: &'static str,
    revision: CoreRevision,
    on_value: F,
) where
    T: DeserializeOwned + Clone + Send + 'static,
    F: FnMut(T) -> Fut + Send + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let mut on_value = on_value;
    loop {
        if !stream_is_current(revision) {
            return;
        }
        let Some(mut stream) = (match connect(path, revision).await {
            Ok(stream) => stream,
            Err(error) => {
                crate::log::error(format_args!("WS {path} 获取核心会话失败：{error}"));
                mark_stopped(revision);
                return;
            }
        }) else {
            if !wait_to_reconnect(revision).await {
                return;
            }
            continue;
        };
        loop {
            if !stream_is_current(revision) {
                return;
            }
            match stream.next::<T>().await {
                Ok(Some(value)) => {
                    if !stream_is_current(revision) {
                        return;
                    }
                    if !on_value(value).await {
                        mark_stopped(revision);
                        return;
                    }
                }
                Ok(None) => break,
                Err(error @ crate::network::websocket::Error::Json(_)) => {
                    crate::log::error(format_args!("WS {path} 消息解析失败：{error}"));
                }
                Err(error) => {
                    crate::log::error(format_args!("WS {path} 消息读取失败：{error}"));
                    break;
                }
            }
        }
        if !wait_to_reconnect(revision).await {
            return;
        }
    }
}

async fn wait_to_reconnect(revision: CoreRevision) -> bool {
    if !stream_is_current(revision) {
        return false;
    }
    tokio::time::sleep(RECONNECT_DELAY).await;
    true
}

#[cfg(test)]
#[path = "stream_test.rs"]
pub(crate) mod tests;
