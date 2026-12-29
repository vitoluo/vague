// 客户端主进程与网络模块进程内存采样（单飞防重入）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use sysinfo::{Pid, ProcessesToUpdate, System};

/// 汇总客户端主进程与网络模块进程的内存占用。
fn total_client_memory_bytes(vague_rss: u64, helper_rss: u64) -> u64 {
    vague_rss.saturating_add(helper_rss)
}

struct PendingGuard<'a>(&'a AtomicBool);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct ClientMetricsSampler {
    system: Mutex<System>,
    pending: AtomicBool,
}

impl ClientMetricsSampler {
    fn new() -> Self {
        Self {
            system: Mutex::new(System::new()),
            pending: AtomicBool::new(false),
        }
    }

    fn try_begin(&self) -> Option<PendingGuard<'_>> {
        if self.pending.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(PendingGuard(&self.pending))
        }
    }

    fn sample_blocking(&self) -> Option<u64> {
        let _guard = self.try_begin()?;
        let pid = Pid::from_u32(std::process::id());
        let vague_rss = {
            let mut system = self
                .system
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            system.process(pid).map_or(0, sysinfo::Process::memory)
        };
        // 先释放 Mutex<System> 守卫，避免与 session 内部锁嵌套。
        let helper_rss = super::session::helper_memory_bytes();
        Some(total_client_memory_bytes(vague_rss, helper_rss))
    }
}

static CLIENT_METRICS_SAMPLER: OnceLock<ClientMetricsSampler> = OnceLock::new();

/// 在阻塞线程中采样客户端主进程与活跃网络模块的合计 RSS。
/// 已有采样进行中时返回 `None`。
pub(crate) fn sample_client_memory_blocking() -> Option<u64> {
    CLIENT_METRICS_SAMPLER
        .get_or_init(ClientMetricsSampler::new)
        .sample_blocking()
}

#[cfg(test)]
#[path = "metrics_test.rs"]
mod tests;
