use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

mod io;
mod sampler;

pub use io::{MaybeTrackedIo, TrackedIo};
use sampler::{
    build_connection_snapshot, finalize_closed_entry, format_shanghai_rfc3339, sample_once_inner,
    trigger_close,
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RECENTLY_CLOSED: usize = 1000;

/// 连接进入核心的入站来源。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InboundType {
    Http,
    Tun,
    Internal,
}

/// 连接传输层协议类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkType {
    Tcp,
    Udp,
}

/// 注册活跃连接时的不可变元数据。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionMeta {
    pub inbound_type: InboundType,
    pub network: NetworkType,
    pub host: String,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub rule_type: String,
    pub rule_payload: String,
    pub outbound: String,
}

/// 单条活跃连接的完整状态快照。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: u64,
    pub inbound_type: InboundType,
    pub network: NetworkType,
    pub host: String,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub rule_type: String,
    pub rule_payload: String,
    pub outbound: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_rate: u64,
    pub download_rate: u64,
    pub start_time: String,
}

/// 全局实时流量速率与累计字节汇总。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub upload_rate: u64,
    pub download_rate: u64,
    pub total_upload: u64,
    pub total_download: u64,
}

/// 追踪器全局快照（包含流量汇总、活跃连接与本采样间隔内已关闭连接）。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrackerSnapshot {
    pub summary: TrafficSummary,
    pub connections: Vec<ConnectionSnapshot>,
    #[serde(default)]
    pub closed_connections: Vec<ConnectionSnapshot>,
}

/// 强制关闭底层连接的回调类型。
pub type CloseCallback = Arc<dyn Fn() + Send + Sync>;

/// 每次采样完成后触发的只读快照回调类型。
pub type SampleHook = Arc<dyn Fn(&TrackerSnapshot, Instant) + Send + Sync>;

struct ActiveConnection {
    meta: ConnectionMeta,
    start_time: String,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
    last_sampled_upload: u64,
    last_sampled_download: u64,
    last_upload_rate: u64,
    last_download_rate: u64,
    cancel_tx: watch::Sender<bool>,
    close_cb: Option<CloseCallback>,
}

#[derive(Default)]
struct TrackerState {
    active: HashMap<u64, ActiveConnection>,
    recently_closed: VecDeque<ConnectionSnapshot>,
    last_total_upload: u64,
    last_total_download: u64,
    last_upload_rate: u64,
    last_download_rate: u64,
}

struct TrackerInner {
    next_id: AtomicU64,
    total_upload: Arc<AtomicU64>,
    total_download: Arc<AtomicU64>,
    state: Mutex<TrackerState>,
    snapshot_tx: watch::Sender<TrackerSnapshot>,
    sampler_stop: watch::Sender<bool>,
    sampler_task: Mutex<Option<JoinHandle<()>>>,
    sample_hook: Mutex<Option<SampleHook>>,
}

impl Drop for TrackerInner {
    fn drop(&mut self) {
        self.sampler_stop.send_replace(true);
        if let Some(task) = self
            .sampler_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            task.abort();
        }
    }
}

/// 核心活跃连接追踪器与按秒流量汇总器。
#[derive(Clone)]
pub struct ConnectionTracker {
    inner: Arc<TrackerInner>,
}

impl ConnectionTracker {
    /// 创建连接追踪器；若当前处于 Tokio 运行时内则启动每秒采样任务。
    pub fn new() -> Self {
        let (snapshot_tx, _) = watch::channel(TrackerSnapshot::default());
        let (sampler_stop, mut sampler_stop_rx) = watch::channel(false);
        let inner = Arc::new(TrackerInner {
            next_id: AtomicU64::new(1),
            total_upload: Arc::new(AtomicU64::new(0)),
            total_download: Arc::new(AtomicU64::new(0)),
            state: Mutex::new(TrackerState::default()),
            snapshot_tx,
            sampler_stop,
            sampler_task: Mutex::new(None),
            sample_hook: Mutex::new(None),
        });
        spawn_sampler_if_in_runtime(&inner, &mut sampler_stop_rx);
        Self { inner }
    }

    /// 注册一条新活跃连接并返回生命周期守卫；守卫释放时自动从活跃表注销。
    pub fn register(
        &self,
        meta: ConnectionMeta,
        close_cb: Option<CloseCallback>,
    ) -> ConnectionGuard {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let upload_bytes = Arc::new(AtomicU64::new(0));
        let download_bytes = Arc::new(AtomicU64::new(0));
        let (cancel_tx, _) = watch::channel(false);
        let entry = ActiveConnection {
            meta,
            start_time: format_shanghai_rfc3339(),
            upload_bytes: Arc::clone(&upload_bytes),
            download_bytes: Arc::clone(&download_bytes),
            last_sampled_upload: 0,
            last_sampled_download: 0,
            last_upload_rate: 0,
            last_download_rate: 0,
            cancel_tx: cancel_tx.clone(),
            close_cb,
        };
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .insert(id, entry);

        ConnectionGuard {
            id,
            inner: Arc::clone(&self.inner),
            counter: TrafficCounter {
                conn_upload: upload_bytes,
                conn_download: download_bytes,
                total_upload: Arc::clone(&self.inner.total_upload),
                total_download: Arc::clone(&self.inner.total_download),
            },
            cancel_tx,
        }
    }

    /// 按连接 ID 关闭单条活跃连接；命中返回 `true`。
    pub fn close_connection(&self, id: u64) -> bool {
        let entry = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = state.active.remove(&id);
            if let Some(ref entry) = entry {
                finalize_closed_entry(&mut state, id, entry);
            }
            entry
        };
        let Some(entry) = entry else {
            return false;
        };
        trigger_close(entry);
        true
    }

    /// 精确关闭满足谓词条件的活跃连接（锁外执行关闭回调），返回关闭数量。
    pub fn close_connections_matching(&self, predicate: impl Fn(&ConnectionMeta) -> bool) -> usize {
        let entries: Vec<ActiveConnection> = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut ids: Vec<u64> = state
                .active
                .iter()
                .filter_map(|(&id, entry)| predicate(&entry.meta).then_some(id))
                .collect();
            ids.sort_unstable();
            let mut closed = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(entry) = state.active.remove(&id) {
                    finalize_closed_entry(&mut state, id, &entry);
                    closed.push(entry);
                }
            }
            closed
        };
        let count = entries.len();
        for entry in entries {
            trigger_close(entry);
        }
        count
    }

    /// 关闭全部活跃连接并返回关闭数量。
    pub fn close_all_connections(&self) -> usize {
        let entries: Vec<ActiveConnection> = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut drained: Vec<(u64, ActiveConnection)> = state.active.drain().collect();
            drained.sort_unstable_by_key(|(id, _)| *id);
            for (id, entry) in &drained {
                finalize_closed_entry(&mut state, *id, entry);
            }
            drained.into_iter().map(|(_, entry)| entry).collect()
        };
        let count = entries.len();
        for entry in entries {
            trigger_close(entry);
        }
        count
    }

    /// 执行一次按秒采样，更新全局速率、活跃连接速率并推送新快照。
    pub fn sample_once(&self) -> TrackerSnapshot {
        sample_once_inner(&self.inner)
    }

    /// 返回当前全部活跃连接的编号与只读元数据副本，持锁期间不执行耗时操作。
    pub fn active_connection_metas(&self) -> Vec<(u64, ConnectionMeta)> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .active
            .iter()
            .map(|(&id, entry)| (id, entry.meta.clone()))
            .collect()
    }

    /// 返回包含最新活跃连接与全局累计流量的当前快照。
    pub fn snapshot(&self) -> TrackerSnapshot {
        let total_upload = self.inner.total_upload.load(Ordering::Relaxed);
        let total_download = self.inner.total_download.load(Ordering::Relaxed);
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut connections: Vec<ConnectionSnapshot> = state
            .active
            .iter()
            .map(|(&id, entry)| {
                build_connection_snapshot(
                    id,
                    entry,
                    entry.upload_bytes.load(Ordering::Relaxed),
                    entry.download_bytes.load(Ordering::Relaxed),
                    entry.last_upload_rate,
                    entry.last_download_rate,
                )
            })
            .collect();
        connections.sort_unstable_by_key(|item| item.id);
        TrackerSnapshot {
            summary: TrafficSummary {
                upload_rate: state.last_upload_rate,
                download_rate: state.last_download_rate,
                total_upload,
                total_download,
            },
            connections,
            closed_connections: Vec::new(),
        }
    }

    /// 订阅每秒采样的追踪器快照变化。
    pub fn subscribe(&self) -> watch::Receiver<TrackerSnapshot> {
        self.inner.snapshot_tx.subscribe()
    }

    /// 设置每次采样完成后的回调钩子（在 `TrackerState` 锁外触发）。
    pub fn set_sample_hook(&self, hook: SampleHook) {
        *self
            .inner
            .sample_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// 停止后台采样任务。
    pub fn shutdown(&self) {
        self.inner.sampler_stop.send_replace(true);
        if let Some(task) = self
            .inner
            .sampler_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            task.abort();
        }
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn spawn_sampler_if_in_runtime(
    inner: &Arc<TrackerInner>,
    sampler_stop_rx: &mut watch::Receiver<bool>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak: Weak<TrackerInner> = Arc::downgrade(inner);
    let mut stop_rx = sampler_stop_rx.clone();
    let task = handle.spawn(async move {
        let mut ticker = interval_at(Instant::now() + SAMPLE_INTERVAL, SAMPLE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                }
                _ = ticker.tick() => {
                    let Some(inner) = weak.upgrade() else { break; };
                    let _ = sample_once_inner(&inner);
                }
            }
        }
    });
    *inner
        .sampler_task
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
}

/// 轻量流量字节计数器，可跨任务或由 `TrackedIo` 共享更新。
#[derive(Clone)]
pub struct TrafficCounter {
    conn_upload: Arc<AtomicU64>,
    conn_download: Arc<AtomicU64>,
    total_upload: Arc<AtomicU64>,
    total_download: Arc<AtomicU64>,
}

impl TrafficCounter {
    pub fn add_upload(&self, bytes: u64) {
        if bytes > 0 {
            self.conn_upload.fetch_add(bytes, Ordering::Relaxed);
            self.total_upload.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_download(&self, bytes: u64) {
        if bytes > 0 {
            self.conn_download.fetch_add(bytes, Ordering::Relaxed);
            self.total_download.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn current_download(&self) -> u64 {
        self.conn_download.load(Ordering::Relaxed)
    }
}

/// 活跃连接生命周期守卫；释放时幂等注销活跃记录但保留全局累计字节。
pub struct ConnectionGuard {
    id: u64,
    inner: Arc<TrackerInner>,
    counter: TrafficCounter,
    cancel_tx: watch::Sender<bool>,
}

impl ConnectionGuard {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn counter(&self) -> TrafficCounter {
        self.counter.clone()
    }

    pub fn add_upload(&self, bytes: u64) {
        self.counter.add_upload(bytes);
    }

    pub fn add_download(&self, bytes: u64) {
        self.counter.add_download(bytes);
    }

    pub fn cancel_signal(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = state.active.remove(&self.id) {
            finalize_closed_entry(&mut state, self.id, &entry);
        }
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
