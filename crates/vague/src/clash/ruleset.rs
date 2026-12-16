use std::{
    collections::HashMap,
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::Result;
use tokio::{
    sync::{Notify, mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use vague_core::routing::{
    parser::{ParsedRuleProvider, RuleProviderType, RuleSetBehavior, RuleSetFormat},
    ruleset::{parse_ruleset_bytes, resolve_provider_path},
};

/// 远程规则集拉取返回 Future 类型。
pub(crate) type FetchFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'static>>;

/// 远程 RULE-SET 出站拉取抽象，由调用方注入以经内部路由出站请求。
pub(crate) trait RuleSetFetcher: Send + Sync {
    /// 拉取指定 URL 的原始规则集字节流。
    fn fetch(&self, url: &str) -> FetchFuture;
}

const DEFAULT_RULESET_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const PROXY_RETRY_MAX_ATTEMPTS: usize = 3;
const COALESCE_WINDOW: Duration = Duration::from_secs(5);

/// 规则集重试与批次汇聚策略参数。
#[derive(Clone, Copy, Debug)]
pub(crate) struct RefreshPolicy {
    pub immediate_backoffs: [Duration; PROXY_RETRY_MAX_ATTEMPTS],
    pub active_backoffs: [Duration; PROXY_RETRY_MAX_ATTEMPTS],
    pub coalesce_window: Duration,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            immediate_backoffs: [
                Duration::ZERO,
                Duration::from_secs(2),
                Duration::from_secs(4),
            ],
            active_backoffs: [
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
            ],
            coalesce_window: COALESCE_WINDOW,
        }
    }
}

/// 基于应用内部 HTTP 客户端的默认规则集拉取器（开启代理时经本地 HTTP 代理出站；代理与 TUN 全关闭时走宿主 OS 直连）。
#[derive(Clone, Debug)]
pub(crate) struct HttpRuleSetFetcher {
    timeout: Duration,
}

impl HttpRuleSetFetcher {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Default for HttpRuleSetFetcher {
    fn default() -> Self {
        Self::new(DEFAULT_RULESET_FETCH_TIMEOUT)
    }
}

impl RuleSetFetcher for HttpRuleSetFetcher {
    fn fetch(&self, url: &str) -> FetchFuture {
        let url = url.to_owned();
        let timeout = self.timeout;
        Box::pin(async move {
            crate::network::http::download_bytes(&url, timeout)
                .await
                .map_err(|error| {
                    let safe_url = crate::network::http::sanitize_url(&url);
                    anyhow::anyhow!("拉取规则集 {safe_url} 失败：{error}")
                })
        })
    }
}

/// 规则集后台刷新任务组；释放或显式关闭时取消所有后台任务。
pub(crate) struct RefreshTaskGroup {
    stop_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl RefreshTaskGroup {
    /// 创建空任务组。
    pub fn empty() -> Self {
        let (stop_tx, _) = watch::channel(false);
        Self {
            stop_tx,
            handles: Vec::new(),
        }
    }

    /// 停止并中止所有后台刷新任务。
    pub fn shutdown(&mut self) {
        let _ = self.stop_tx.send(true);
        for handle in self.handles.drain(..) {
            handle.abort();
        }
    }
}

impl Drop for RefreshTaskGroup {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 远程规则集后台刷新启动上下文。
pub(crate) struct RefreshContext<'a> {
    pub runtime: &'a tokio::runtime::Handle,
    pub ruleset_dir: &'a Path,
    pub fetcher: &'a Arc<dyn RuleSetFetcher>,
    pub generation: u64,
    pub current_generation: &'a Arc<AtomicU64>,
    pub commit_lock: &'a Arc<Mutex<()>>,
    pub proxy_active: watch::Receiver<bool>,
}

/// 在途下载计数守卫；仅包裹实际拉取、校验写盘与入队阶段，归零时唤醒汇聚器。
struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
    in_flight_idle: Arc<Notify>,
}

impl InFlightGuard {
    fn acquire(in_flight: &Arc<AtomicUsize>, in_flight_idle: &Arc<Notify>) -> Self {
        in_flight.fetch_add(1, Ordering::AcqRel);
        Self {
            in_flight: Arc::clone(in_flight),
            in_flight_idle: Arc::clone(in_flight_idle),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.in_flight_idle.notify_one();
        }
    }
}

enum WriteOutcome {
    Written,
    Failed,
    Stopped,
}

enum RoundOutcome {
    Completed,
    NextRoundNow,
    Stop,
}

struct ProviderTask {
    name: String,
    url: String,
    target_path: PathBuf,
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
    interval_secs: u64,
    initial_delay: Duration,
    blocking_runtime: tokio::runtime::Handle,
    fetcher: Arc<dyn RuleSetFetcher>,
    generation: u64,
    current_generation: Arc<AtomicU64>,
    commit_lock: Arc<Mutex<()>>,
    stop_rx: watch::Receiver<bool>,
    proxy_active: watch::Receiver<bool>,
    in_flight: Arc<AtomicUsize>,
    in_flight_idle: Arc<Notify>,
    updated_tx: mpsc::UnboundedSender<String>,
    policy: RefreshPolicy,
}

struct CoalescerTask {
    updated_rx: mpsc::UnboundedReceiver<String>,
    in_flight: Arc<AtomicUsize>,
    in_flight_idle: Arc<Notify>,
    stop_rx: watch::Receiver<bool>,
    generation: u64,
    current_generation: Arc<AtomicU64>,
    coalesce_window: Duration,
    on_updated: Arc<dyn Fn(Vec<String>, u64) + Send + Sync>,
}

/// 为全部远程 `http` 规则集启动后台刷新任务，校验并原子落盘后经 5 秒汇聚窗口批量通知核心增量重载。
pub(crate) fn spawn_http_refreshes<F>(
    ctx: RefreshContext<'_>,
    providers: &HashMap<String, ParsedRuleProvider>,
    on_updated: F,
) -> RefreshTaskGroup
where
    F: Fn(Vec<String>, u64) + Send + Sync + 'static,
{
    spawn_http_refreshes_with_policy(ctx, providers, RefreshPolicy::default(), on_updated)
}

pub(crate) fn spawn_http_refreshes_with_policy<F>(
    ctx: RefreshContext<'_>,
    providers: &HashMap<String, ParsedRuleProvider>,
    policy: RefreshPolicy,
    on_updated: F,
) -> RefreshTaskGroup
where
    F: Fn(Vec<String>, u64) + Send + Sync + 'static,
{
    let RefreshContext {
        runtime,
        ruleset_dir,
        fetcher,
        generation,
        current_generation,
        commit_lock,
        proxy_active,
    } = ctx;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut handles = Vec::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_idle = Arc::new(Notify::new());
    let (updated_tx, updated_rx) = mpsc::unbounded_channel();

    for provider in providers.values() {
        if provider.provider_type != RuleProviderType::Http {
            continue;
        }
        let Some(url) = provider.url.clone() else {
            continue;
        };
        let target_path = match resolve_provider_path(ruleset_dir, provider) {
            Ok(path) => path,
            Err(error) => {
                crate::log::warning(format_args!(
                    "跳过远程规则集 {} 刷新：{error}",
                    provider.name
                ));
                continue;
            }
        };

        let interval_secs = provider.interval;
        if interval_secs == 0 && target_path.exists() {
            continue;
        }

        let initial_delay = if interval_secs == 0 {
            Duration::ZERO
        } else {
            compute_initial_refresh_delay(&target_path, Duration::from_secs(interval_secs))
        };

        let task = ProviderTask {
            name: provider.name.clone(),
            url,
            target_path,
            behavior: provider.behavior,
            format: provider.format,
            interval_secs,
            initial_delay,
            blocking_runtime: runtime.clone(),
            fetcher: Arc::clone(fetcher),
            generation,
            current_generation: Arc::clone(current_generation),
            commit_lock: Arc::clone(commit_lock),
            stop_rx: stop_rx.clone(),
            proxy_active: proxy_active.clone(),
            in_flight: Arc::clone(&in_flight),
            in_flight_idle: Arc::clone(&in_flight_idle),
            updated_tx: updated_tx.clone(),
            policy,
        };
        handles.push(runtime.spawn(run_provider_task(task)));
    }

    drop(updated_tx);
    if !handles.is_empty() {
        let coalescer = CoalescerTask {
            updated_rx,
            in_flight,
            in_flight_idle,
            stop_rx,
            generation,
            current_generation: Arc::clone(current_generation),
            coalesce_window: policy.coalesce_window,
            on_updated: Arc::new(on_updated),
        };
        handles.push(runtime.spawn(run_coalescer(coalescer)));
    }

    RefreshTaskGroup { stop_tx, handles }
}

async fn run_provider_task(mut task: ProviderTask) {
    if !wait_or_stop(&mut task.stop_rx, task.initial_delay).await {
        return;
    }

    loop {
        if task.is_stopped() {
            return;
        }

        let outcome = if *task.proxy_active.borrow_and_update() {
            run_active_proxy_round(&mut task).await
        } else {
            run_no_proxy_round(&mut task).await
        };

        match outcome {
            RoundOutcome::Stop => return,
            RoundOutcome::NextRoundNow => continue,
            RoundOutcome::Completed => {
                if task.interval_secs == 0 {
                    return;
                }
                if !wait_or_stop(&mut task.stop_rx, Duration::from_secs(task.interval_secs)).await {
                    return;
                }
            }
        }
    }
}

async fn run_no_proxy_round(task: &mut ProviderTask) -> RoundOutcome {
    let guard = InFlightGuard::acquire(&task.in_flight, &task.in_flight_idle);

    enum DirectFetch {
        Fetched(Result<Vec<u8>>),
        ProxyActivated,
        Stop,
    }

    let fetch_result = tokio::select! {
        biased;
        _ = wait_stop(&mut task.stop_rx) => DirectFetch::Stop,
        activated = wait_proxy_state(&mut task.proxy_active, true) => {
            if activated {
                DirectFetch::ProxyActivated
            } else {
                DirectFetch::Stop
            }
        }
        result = task.fetcher.fetch(&task.url) => DirectFetch::Fetched(result),
    };

    match fetch_result {
        DirectFetch::Stop => RoundOutcome::Stop,
        DirectFetch::ProxyActivated => {
            // 代理在直连拉取在途期间开启：取消在途直连并延续持有同一守卫，消除切换间隙误提前汇聚。
            run_proxy_retries(task, true, Some(guard), None).await
        }
        DirectFetch::Fetched(result) => {
            match result {
                Ok(bytes) => match task.validate_and_write(bytes).await {
                    WriteOutcome::Written => {
                        let _ = task.updated_tx.send(task.name.clone());
                        drop(guard);
                        return RoundOutcome::Completed;
                    }
                    WriteOutcome::Stopped => return RoundOutcome::Stop,
                    WriteOutcome::Failed => {}
                },
                Err(error) => {
                    crate::log::warning(format_args!("拉取远程规则集 {} 失败：{error}", task.name));
                }
            }
            drop(guard);

            let round_deadline = (task.interval_secs > 0)
                .then(|| Instant::now() + Duration::from_secs(task.interval_secs));
            if *task.proxy_active.borrow_and_update() {
                return run_proxy_retries(task, true, None, round_deadline).await;
            }

            // 无代理下失败不原地重试，挂起等待代理开启、任务停止或本轮周期结束。
            tokio::select! {
                biased;
                _ = wait_stop(&mut task.stop_rx) => RoundOutcome::Stop,
                _ = wait_deadline(round_deadline) => RoundOutcome::NextRoundNow,
                activated = wait_proxy_state(&mut task.proxy_active, true) => {
                    if activated {
                        run_proxy_retries(task, true, None, round_deadline).await
                    } else {
                        RoundOutcome::Stop
                    }
                }
            }
        }
    }
}

async fn run_active_proxy_round(task: &mut ProviderTask) -> RoundOutcome {
    let guard = InFlightGuard::acquire(&task.in_flight, &task.in_flight_idle);

    let fetch_result = tokio::select! {
        biased;
        _ = wait_stop(&mut task.stop_rx) => return RoundOutcome::Stop,
        result = task.fetcher.fetch(&task.url) => result,
    };

    match fetch_result {
        Ok(bytes) => match task.validate_and_write(bytes).await {
            WriteOutcome::Written => {
                let _ = task.updated_tx.send(task.name.clone());
                drop(guard);
                return RoundOutcome::Completed;
            }
            WriteOutcome::Stopped => return RoundOutcome::Stop,
            WriteOutcome::Failed => {}
        },
        Err(error) => {
            crate::log::warning(format_args!("拉取远程规则集 {} 失败：{error}", task.name));
        }
    }
    drop(guard);

    let round_deadline =
        (task.interval_secs > 0).then(|| Instant::now() + Duration::from_secs(task.interval_secs));
    run_proxy_retries(task, false, None, round_deadline).await
}

async fn run_proxy_retries(
    task: &mut ProviderTask,
    immediate_first: bool,
    mut carried_guard: Option<InFlightGuard>,
    mut round_deadline: Option<Instant>,
) -> RoundOutcome {
    let backoffs = if immediate_first {
        task.policy.immediate_backoffs
    } else {
        task.policy.active_backoffs
    };

    let mut attempt = 0;
    while attempt < PROXY_RETRY_MAX_ATTEMPTS {
        if task.is_stopped() {
            return RoundOutcome::Stop;
        }

        let backoff = backoffs[attempt];
        if !backoff.is_zero() {
            carried_guard.take();
            enum BackoffOutcome {
                Elapsed,
                ProxyDisabled,
                DeadlineReached,
                Stop,
            }

            let wait = tokio::select! {
                biased;
                _ = wait_stop(&mut task.stop_rx) => BackoffOutcome::Stop,
                _ = wait_deadline(round_deadline) => BackoffOutcome::DeadlineReached,
                disabled = wait_proxy_state(&mut task.proxy_active, false) => {
                    if disabled {
                        BackoffOutcome::ProxyDisabled
                    } else {
                        BackoffOutcome::Stop
                    }
                }
                _ = tokio::time::sleep(backoff) => BackoffOutcome::Elapsed,
            };

            match wait {
                BackoffOutcome::Stop => return RoundOutcome::Stop,
                BackoffOutcome::DeadlineReached => return RoundOutcome::NextRoundNow,
                BackoffOutcome::ProxyDisabled => {
                    // 退避中途代理全关：暂停挂起等待代理重开且不消耗当前 attempt。
                    if let Some(outcome) = wait_proxy_resumed(task, round_deadline).await {
                        return outcome;
                    }
                }
                BackoffOutcome::Elapsed => {}
            }
        }

        // 发起拉取前复检代理状态，防止边界瞬间关闭代理后误耗 attempt。
        while !*task.proxy_active.borrow_and_update() {
            carried_guard.take();
            if let Some(outcome) = wait_proxy_resumed(task, round_deadline).await {
                return outcome;
            }
        }
        if task.is_stopped() {
            return RoundOutcome::Stop;
        }

        let guard = carried_guard
            .take()
            .unwrap_or_else(|| InFlightGuard::acquire(&task.in_flight, &task.in_flight_idle));

        let fetch_result = tokio::select! {
            biased;
            _ = wait_stop(&mut task.stop_rx) => return RoundOutcome::Stop,
            result = task.fetcher.fetch(&task.url) => result,
        };

        match fetch_result {
            Ok(bytes) => match task.validate_and_write(bytes).await {
                WriteOutcome::Written => {
                    let _ = task.updated_tx.send(task.name.clone());
                    drop(guard);
                    return RoundOutcome::Completed;
                }
                WriteOutcome::Stopped => return RoundOutcome::Stop,
                WriteOutcome::Failed => {}
            },
            Err(error) => {
                crate::log::warning(format_args!(
                    "代理重试拉取远程规则集 {} 失败（第 {}/{} 次）：{error}",
                    task.name,
                    attempt + 1,
                    PROXY_RETRY_MAX_ATTEMPTS
                ));
            }
        }
        drop(guard);

        if round_deadline.is_none() && task.interval_secs > 0 {
            round_deadline = Some(Instant::now() + Duration::from_secs(task.interval_secs));
        }
        attempt += 1;
    }

    crate::log::warning(format_args!(
        "远程规则集 {} 代理重试已达上限（{} 次），本轮放弃",
        task.name, PROXY_RETRY_MAX_ATTEMPTS
    ));
    RoundOutcome::Completed
}

async fn wait_proxy_resumed(
    task: &mut ProviderTask,
    round_deadline: Option<Instant>,
) -> Option<RoundOutcome> {
    tokio::select! {
        biased;
        _ = wait_stop(&mut task.stop_rx) => Some(RoundOutcome::Stop),
        _ = wait_deadline(round_deadline) => Some(RoundOutcome::NextRoundNow),
        activated = wait_proxy_state(&mut task.proxy_active, true) => {
            if activated {
                None
            } else {
                Some(RoundOutcome::Stop)
            }
        }
    }
}

impl ProviderTask {
    fn is_stopped(&self) -> bool {
        *self.stop_rx.borrow() || self.current_generation.load(Ordering::Acquire) != self.generation
    }

    async fn validate_and_write(&self, bytes: Vec<u8>) -> WriteOutcome {
        if self.is_stopped() {
            return WriteOutcome::Stopped;
        }
        let task_name = self.name.clone();
        let task_path = self.target_path.clone();
        let task_gen_ref = Arc::clone(&self.current_generation);
        let task_commit_lock = Arc::clone(&self.commit_lock);
        let stop_check_rx = self.stop_rx.clone();
        let generation = self.generation;
        let behavior = self.behavior;
        let format = self.format;

        match self
            .blocking_runtime
            .spawn_blocking(move || {
                if *stop_check_rx.borrow() || task_gen_ref.load(Ordering::Acquire) != generation {
                    return WriteOutcome::Stopped;
                }

                if let Err(error) = parse_ruleset_bytes(&bytes, behavior, format) {
                    crate::log::warning(format_args!(
                        "远程规则集 {task_name} 内容校验失败，保留本地缓存：{error}"
                    ));
                    return WriteOutcome::Failed;
                }

                let _commit_guard = task_commit_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *stop_check_rx.borrow() || task_gen_ref.load(Ordering::Acquire) != generation {
                    return WriteOutcome::Stopped;
                }

                if let Err(error) = vague_common::fs::atomic_write_file(&task_path, &bytes) {
                    crate::log::warning(format_args!(
                        "写入远程规则集 {task_name} 缓存失败（{}）：{error}",
                        task_path.display()
                    ));
                    return WriteOutcome::Failed;
                }

                WriteOutcome::Written
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                crate::log::warning(format_args!(
                    "提交远程规则集 {} 更新失败：{error}",
                    self.name
                ));
                WriteOutcome::Failed
            }
        }
    }
}

async fn run_coalescer(mut task: CoalescerTask) {
    loop {
        let first = tokio::select! {
            biased;
            _ = wait_stop(&mut task.stop_rx) => return,
            item = task.updated_rx.recv() => match item {
                Some(name) => name,
                None => return,
            },
        };
        if task.current_generation.load(Ordering::Acquire) != task.generation {
            return;
        }

        let mut pending = vec![first];
        let deadline = Instant::now() + task.coalesce_window;

        loop {
            drain_pending(&mut task.updated_rx, &mut pending);
            if *task.stop_rx.borrow()
                || task.current_generation.load(Ordering::Acquire) != task.generation
            {
                return;
            }
            if task.in_flight.load(Ordering::Acquire) == 0 {
                flush_batch(
                    &task.on_updated,
                    &task.current_generation,
                    task.generation,
                    &mut pending,
                );
                break;
            }

            let notified = task.in_flight_idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if task.in_flight.load(Ordering::Acquire) == 0 {
                drain_pending(&mut task.updated_rx, &mut pending);
                if *task.stop_rx.borrow()
                    || task.current_generation.load(Ordering::Acquire) != task.generation
                {
                    return;
                }
                flush_batch(
                    &task.on_updated,
                    &task.current_generation,
                    task.generation,
                    &mut pending,
                );
                break;
            }

            tokio::select! {
                biased;
                _ = wait_stop(&mut task.stop_rx) => return,
                item = task.updated_rx.recv() => match item {
                    Some(name) => push_unique(&mut pending, name),
                    None => {
                        drain_pending(&mut task.updated_rx, &mut pending);
                        if !*task.stop_rx.borrow() {
                            flush_batch(
                                &task.on_updated,
                                &task.current_generation,
                                task.generation,
                                &mut pending,
                            );
                        }
                        return;
                    }
                },
                _ = &mut notified => {
                    drain_pending(&mut task.updated_rx, &mut pending);
                    if *task.stop_rx.borrow()
                        || task.current_generation.load(Ordering::Acquire) != task.generation
                    {
                        return;
                    }
                    if task.in_flight.load(Ordering::Acquire) == 0 {
                        flush_batch(
                            &task.on_updated,
                            &task.current_generation,
                            task.generation,
                            &mut pending,
                        );
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drain_pending(&mut task.updated_rx, &mut pending);
                    if *task.stop_rx.borrow()
                        || task.current_generation.load(Ordering::Acquire) != task.generation
                    {
                        return;
                    }
                    flush_batch(
                        &task.on_updated,
                        &task.current_generation,
                        task.generation,
                        &mut pending,
                    );
                    break;
                }
            }
        }
    }
}

fn push_unique(pending: &mut Vec<String>, name: String) {
    if !pending.contains(&name) {
        pending.push(name);
    }
}

fn drain_pending(rx: &mut mpsc::UnboundedReceiver<String>, pending: &mut Vec<String>) {
    while let Ok(name) = rx.try_recv() {
        push_unique(pending, name);
    }
}

fn flush_batch(
    on_updated: &Arc<dyn Fn(Vec<String>, u64) + Send + Sync>,
    current_generation: &Arc<AtomicU64>,
    generation: u64,
    pending: &mut Vec<String>,
) {
    if pending.is_empty() || current_generation.load(Ordering::Acquire) != generation {
        pending.clear();
        return;
    }
    let batch = std::mem::take(pending);
    on_updated(batch, generation);
}

fn compute_initial_refresh_delay(path: &Path, interval: Duration) -> Duration {
    let Ok(metadata) = fs::metadata(path) else {
        return Duration::ZERO;
    };
    let Ok(mtime) = metadata.modified() else {
        return Duration::ZERO;
    };
    let elapsed = SystemTime::now()
        .duration_since(mtime)
        .unwrap_or(Duration::ZERO);
    interval.saturating_sub(elapsed)
}

async fn wait_or_stop(stop_rx: &mut watch::Receiver<bool>, duration: Duration) -> bool {
    if *stop_rx.borrow() {
        return false;
    }
    if duration.is_zero() {
        return true;
    }
    tokio::select! {
        biased;
        _ = wait_stop(stop_rx) => false,
        _ = tokio::time::sleep(duration) => !*stop_rx.borrow(),
    }
}

async fn wait_stop(stop_rx: &mut watch::Receiver<bool>) {
    loop {
        if *stop_rx.borrow_and_update() {
            return;
        }
        if stop_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_proxy_state(rx: &mut watch::Receiver<bool>, target: bool) -> bool {
    loop {
        if *rx.borrow_and_update() == target {
            return true;
        }
        if rx.changed().await.is_err() {
            return false;
        }
    }
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(instant) => tokio::time::sleep_until(instant).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "ruleset_test.rs"]
mod tests;
