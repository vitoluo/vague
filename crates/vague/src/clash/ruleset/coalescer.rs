// 远程托管资源更新批次汇聚器：在时间窗口内或全部在途拉取归零时合并回调。

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc, watch},
    time::Instant,
};

use super::runner::wait_stop;

pub(super) struct CoalescerTask {
    pub(super) updated_rx: mpsc::UnboundedReceiver<String>,
    pub(super) in_flight: Arc<AtomicUsize>,
    pub(super) in_flight_idle: Arc<Notify>,
    pub(super) stop_rx: watch::Receiver<bool>,
    pub(super) generation: u64,
    pub(super) current_generation: Arc<AtomicU64>,
    pub(super) coalesce_window: Duration,
    pub(super) on_updated: Arc<dyn Fn(Vec<String>, u64) + Send + Sync>,
}

pub(super) async fn run_coalescer(mut task: CoalescerTask) {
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
            if drain_and_maybe_flush(
                &mut task.updated_rx,
                &task.stop_rx,
                &task.current_generation,
                task.generation,
                &task.in_flight,
                &task.on_updated,
                &mut pending,
                true,
            ) {
                return;
            }
            if pending.is_empty() {
                break;
            }

            let notified = task.in_flight_idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if drain_and_maybe_flush(
                &mut task.updated_rx,
                &task.stop_rx,
                &task.current_generation,
                task.generation,
                &task.in_flight,
                &task.on_updated,
                &mut pending,
                true,
            ) {
                return;
            }
            if pending.is_empty() {
                break;
            }

            tokio::select! {
                biased;
                _ = wait_stop(&mut task.stop_rx) => return,
                item = task.updated_rx.recv() => match item {
                    Some(name) => push_unique(&mut pending, name),
                    None => {
                        drain_and_maybe_flush(
                            &mut task.updated_rx,
                            &task.stop_rx,
                            &task.current_generation,
                            task.generation,
                            &task.in_flight,
                            &task.on_updated,
                            &mut pending,
                            false,
                        );
                        return;
                    }
                },
                _ = &mut notified => {
                    if drain_and_maybe_flush(
                        &mut task.updated_rx,
                        &task.stop_rx,
                        &task.current_generation,
                        task.generation,
                        &task.in_flight,
                        &task.on_updated,
                        &mut pending,
                        true,
                    ) {
                        return;
                    }
                    if pending.is_empty() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    if drain_and_maybe_flush(
                        &mut task.updated_rx,
                        &task.stop_rx,
                        &task.current_generation,
                        task.generation,
                        &task.in_flight,
                        &task.on_updated,
                        &mut pending,
                        false,
                    ) {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

/// 抽取排空与按条件提交批次的公共逻辑；返回 `true` 表示任务已停止或代次已失效。
#[expect(
    clippy::too_many_arguments,
    reason = "拆散传入字段以避开对 CoalescerTask::in_flight_idle 的不可变借用冲突"
)]
fn drain_and_maybe_flush(
    updated_rx: &mut mpsc::UnboundedReceiver<String>,
    stop_rx: &watch::Receiver<bool>,
    current_generation: &Arc<AtomicU64>,
    generation: u64,
    in_flight: &Arc<AtomicUsize>,
    on_updated: &Arc<dyn Fn(Vec<String>, u64) + Send + Sync>,
    pending: &mut Vec<String>,
    only_when_idle: bool,
) -> bool {
    drain_pending(updated_rx, pending);
    if *stop_rx.borrow() || current_generation.load(Ordering::Acquire) != generation {
        return true;
    }
    if !only_when_idle || in_flight.load(Ordering::Acquire) == 0 {
        flush_batch(on_updated, current_generation, generation, pending);
    }
    false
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
