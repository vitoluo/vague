// 单项远程托管资源的后台拉取、代理切换重试、校验与原子写盘状态机。

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::Result;
use tokio::{
    sync::{Notify, mpsc, watch},
    time::Instant,
};

use super::{PROXY_RETRY_MAX_ATTEMPTS, RefreshPolicy, ResourceValidator, RuleSetFetcher};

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

pub(super) struct ProviderTask {
    pub(super) name: String,
    pub(super) label: String,
    pub(super) url: String,
    pub(super) target_path: PathBuf,
    pub(super) validator: ResourceValidator,
    pub(super) interval_secs: u64,
    pub(super) initial_delay: Duration,
    pub(super) blocking_runtime: tokio::runtime::Handle,
    pub(super) fetcher: Arc<dyn RuleSetFetcher>,
    pub(super) generation: u64,
    pub(super) current_generation: Arc<AtomicU64>,
    pub(super) commit_lock: Arc<Mutex<()>>,
    pub(super) stop_rx: watch::Receiver<bool>,
    pub(super) proxy_active: watch::Receiver<bool>,
    pub(super) in_flight: Arc<AtomicUsize>,
    pub(super) in_flight_idle: Arc<Notify>,
    pub(super) updated_tx: mpsc::UnboundedSender<String>,
    pub(super) policy: RefreshPolicy,
}

pub(super) async fn run_provider_task(mut task: ProviderTask) {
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
            RoundOutcome::NextRoundNow => {}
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
            if let Some(outcome) = handle_fetch_result(task, result, None).await {
                drop(guard);
                return outcome;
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

async fn handle_fetch_result(
    task: &ProviderTask,
    result: Result<Vec<u8>>,
    attempt: Option<usize>,
) -> Option<RoundOutcome> {
    match result {
        Ok(bytes) => match task.validate_and_write(bytes).await {
            WriteOutcome::Written => {
                let _ = task.updated_tx.send(task.name.clone());
                Some(RoundOutcome::Completed)
            }
            WriteOutcome::Stopped => Some(RoundOutcome::Stop),
            WriteOutcome::Failed => None,
        },
        Err(error) => {
            if let Some(index) = attempt {
                crate::log::warning(format_args!(
                    "代理重试拉取{} {} 失败（第 {}/{} 次）：{error}",
                    task.label,
                    task.name,
                    index + 1,
                    PROXY_RETRY_MAX_ATTEMPTS
                ));
            } else {
                crate::log::warning(format_args!(
                    "拉取{} {} 失败：{error}",
                    task.label, task.name
                ));
            }
            None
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

    if let Some(outcome) = handle_fetch_result(task, fetch_result, None).await {
        drop(guard);
        return outcome;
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

    for (attempt, backoff) in backoffs.into_iter().enumerate() {
        if task.is_stopped() {
            return RoundOutcome::Stop;
        }

        if !backoff.is_zero() {
            carried_guard.take();
            if let Some(outcome) = wait_backoff_or_resume(task, backoff, round_deadline).await {
                return outcome;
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

        if let Some(outcome) = handle_fetch_result(task, fetch_result, Some(attempt)).await {
            drop(guard);
            return outcome;
        }
        drop(guard);

        if round_deadline.is_none() && task.interval_secs > 0 {
            round_deadline = Some(Instant::now() + Duration::from_secs(task.interval_secs));
        }
    }

    crate::log::warning(format_args!(
        "{} {} 代理重试已达上限（{} 次），本轮放弃",
        task.label, task.name, PROXY_RETRY_MAX_ATTEMPTS
    ));
    RoundOutcome::Completed
}

async fn wait_backoff_or_resume(
    task: &mut ProviderTask,
    backoff: Duration,
    round_deadline: Option<Instant>,
) -> Option<RoundOutcome> {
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
        BackoffOutcome::Stop => Some(RoundOutcome::Stop),
        BackoffOutcome::DeadlineReached => Some(RoundOutcome::NextRoundNow),
        BackoffOutcome::ProxyDisabled => wait_proxy_resumed(task, round_deadline).await,
        BackoffOutcome::Elapsed => None,
    }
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
        let task_name = self.name.clone();
        let task_label = self.label.clone();
        let task_path = self.target_path.clone();
        let task_gen_ref = Arc::clone(&self.current_generation);
        let task_commit_lock = Arc::clone(&self.commit_lock);
        let stop_check_rx = self.stop_rx.clone();
        let generation = self.generation;
        let validator = Arc::clone(&self.validator);

        match self
            .blocking_runtime
            .spawn_blocking(move || {
                if *stop_check_rx.borrow() || task_gen_ref.load(Ordering::Acquire) != generation {
                    return WriteOutcome::Stopped;
                }

                if let Err(error) = validator(&bytes) {
                    crate::log::warning(format_args!(
                        "{task_label} {task_name} 内容校验失败，保留本地缓存：{error}"
                    ));
                    return WriteOutcome::Failed;
                }

                let _commit_guard = task_commit_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *stop_check_rx.borrow() || task_gen_ref.load(Ordering::Acquire) != generation {
                    return WriteOutcome::Stopped;
                }

                if let Err(error) = vague_common::fs::atomic_write_file(&task_path, &bytes, None) {
                    crate::log::warning(format_args!(
                        "写入{task_label} {task_name} 缓存失败（{}）：{error}",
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
                    "提交{} {} 更新失败：{error}",
                    self.label, self.name
                ));
                WriteOutcome::Failed
            }
        }
    }
}

pub(super) fn compute_initial_refresh_delay(path: &Path, interval: Duration) -> Duration {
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

pub(super) async fn wait_stop(stop_rx: &mut watch::Receiver<bool>) {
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
