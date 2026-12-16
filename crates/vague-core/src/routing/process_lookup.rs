use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinSet};
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

use crate::routing::process_exclusion::{FlowEndpoints, FlowProtocol};

/// 进程归属查询结果中的进程信息。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessInfo {
    pub name: String,
    pub path: Option<String>,
}

/// 单次进程归属查询结果。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessLookupResult {
    Found(ProcessInfo),
    Unknown,
}

/// 程序归属查询因协调器关闭而取消。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LookupCancelled;

/// 按原始端点提交的程序归属查询协调器。
#[derive(Clone)]
pub struct ProcessLookupCoordinator {
    inner: Arc<CoordinatorInner>,
}

struct CoordinatorInner {
    sender: mpsc::UnboundedSender<LookupRequest>,
    shutdown: watch::Sender<bool>,
    finished: watch::Sender<bool>,
    closed: AtomicBool,
    worker: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct LookupRequest {
    endpoints: FlowEndpoints,
    cancelled: Arc<AtomicBool>,
    response: Option<oneshot::Sender<Result<ProcessLookupResult, LookupCancelled>>>,
}

/// 已提交查询的异步结果句柄。
pub struct LookupWaiter {
    receiver: oneshot::Receiver<Result<ProcessLookupResult, LookupCancelled>>,
    cancelled: Arc<AtomicBool>,
}

pub(crate) trait ProcessLookupBackend: Send + Sync + 'static {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>>;
}

impl ProcessLookupCoordinator {
    /// 创建使用平台原生接口的查询协调器。
    pub fn new() -> Self {
        Self::with_backend(Arc::new(SystemBackend))
    }

    pub(crate) fn with_backend(backend: Arc<dyn ProcessLookupBackend>) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        let (shutdown, shutdown_receiver) = watch::channel(false);
        let (finished, _) = watch::channel(false);
        let worker = tokio::spawn(run_coordinator(
            receiver,
            shutdown_receiver,
            backend,
            finished.clone(),
        ));
        Self {
            inner: Arc::new(CoordinatorInner {
                sender,
                shutdown,
                finished,
                closed: AtomicBool::new(false),
                worker: tokio::sync::Mutex::new(Some(worker)),
            }),
        }
    }

    /// 提交查询并立即返回等待句柄；同轮排队的请求由同一批次处理。
    pub fn submit_process(
        &self,
        endpoints: FlowEndpoints,
    ) -> Result<LookupWaiter, LookupCancelled> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(LookupCancelled);
        }
        let (response, receiver) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        self.inner
            .sender
            .send(LookupRequest {
                endpoints: endpoints.canonicalized(),
                cancelled: Arc::clone(&cancelled),
                response: Some(response),
            })
            .map_err(|_| LookupCancelled)?;
        Ok(LookupWaiter {
            receiver,
            cancelled,
        })
    }

    /// 提交并等待单条流的程序归属结果。
    pub async fn lookup_process(
        &self,
        endpoints: FlowEndpoints,
    ) -> Result<ProcessLookupResult, LookupCancelled> {
        self.submit_process(endpoints)?.wait().await
    }

    /// 拒绝后续请求、取消排队请求，并等待已启动的阻塞批次结束。
    pub async fn shutdown(&self) -> Result<(), JoinError> {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.shutdown.send_replace(true);
        let mut finished = self.inner.finished.subscribe();
        let worker = self.inner.worker.lock().await.take();
        let result = match worker {
            Some(worker) => worker.await,
            None => Ok(()),
        };
        while !*finished.borrow() {
            if finished.changed().await.is_err() {
                break;
            }
        }
        result
    }
}

impl Default for ProcessLookupCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl LookupWaiter {
    /// 等待此请求完成；请求取消不会影响同批其他请求。
    pub async fn wait(mut self) -> Result<ProcessLookupResult, LookupCancelled> {
        (&mut self.receiver).await.unwrap_or(Err(LookupCancelled))
    }
}

impl Drop for LookupWaiter {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

async fn run_coordinator(
    mut receiver: mpsc::UnboundedReceiver<LookupRequest>,
    mut shutdown: watch::Receiver<bool>,
    backend: Arc<dyn ProcessLookupBackend>,
    finished: watch::Sender<bool>,
) {
    let _completion = CompletionSignal(finished);
    let mut blocking_tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    receiver.close();
                    cancel_queued(&mut receiver);
                    break;
                }
            }
            request = receiver.recv() => {
                let Some(first) = request else {
                    receiver.close();
                    cancel_queued(&mut receiver);
                    break;
                };
                let queued_at_start = receiver.len();
                let mut batch = Vec::with_capacity(queued_at_start.saturating_add(1));
                batch.push(first);
                for _ in 0..queued_at_start {
                    match receiver.try_recv() {
                        Ok(request) => batch.push(request),
                        Err(_) => break,
                    }
                }
                let backend = Arc::clone(&backend);
                blocking_tasks.spawn_blocking(move || process_batch(batch, backend));
            }
            joined = blocking_tasks.join_next(), if !blocking_tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    crate::log::error(format_args!("程序归属查询阻塞任务失败：{error}"));
                }
            }
        }
    }

    while let Some(joined) = blocking_tasks.join_next().await {
        if let Err(error) = joined {
            crate::log::error(format_args!("程序归属查询阻塞任务失败：{error}"));
        }
    }
}

struct CompletionSignal(watch::Sender<bool>);

impl Drop for CompletionSignal {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

fn cancel_queued(receiver: &mut mpsc::UnboundedReceiver<LookupRequest>) {
    while let Ok(request) = receiver.try_recv() {
        if let Some(response) = request.response {
            let _ = response.send(Err(LookupCancelled));
        }
    }
}

fn process_batch(mut batch: Vec<LookupRequest>, backend: Arc<dyn ProcessLookupBackend>) {
    let mut active_indices = Vec::with_capacity(batch.len());
    let mut queries = Vec::with_capacity(batch.len());

    for (index, request) in batch.iter_mut().enumerate() {
        if request.cancelled.load(Ordering::Acquire) {
            request.response.take();
            continue;
        }
        let query = match request.endpoints.protocol {
            FlowProtocol::Tcp => {
                SocketQuery::tcp(request.endpoints.source, request.endpoints.destination)
            }
            FlowProtocol::Udp => SocketQuery::udp(request.endpoints.source),
        };
        active_indices.push(index);
        queries.push(query);
    }

    if queries.is_empty() {
        return;
    }

    let results = match backend.lookup_batch(&queries) {
        Ok(results) => results,
        Err(_) => {
            for &index in &active_indices {
                if batch[index].cancelled.load(Ordering::Acquire) {
                    batch[index].response.take();
                    continue;
                }
                finish_unknown(&mut batch[index]);
            }
            return;
        }
    };

    for (pos, &index) in active_indices.iter().enumerate() {
        if batch[index].cancelled.load(Ordering::Acquire) {
            batch[index].response.take();
            continue;
        }
        match results.get(pos).and_then(|item| item.as_ref()) {
            Some(identity) if is_trustworthy_name(&identity.name) => {
                finish_found(
                    &mut batch[index],
                    ProcessInfo {
                        name: identity.name.clone(),
                        path: identity.path.clone(),
                    },
                );
            }
            _ => finish_unknown(&mut batch[index]),
        }
    }
}

fn is_trustworthy_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && !name.contains('\u{fffd}') && !name.eq_ignore_ascii_case("Unknown")
}

fn finish_request(request: &mut LookupRequest, result: ProcessLookupResult) {
    if let Some(response) = request.response.take() {
        let _ = response.send(Ok(result));
    }
}

fn finish_unknown(request: &mut LookupRequest) {
    finish_request(request, ProcessLookupResult::Unknown);
}

fn finish_found(request: &mut LookupRequest, info: ProcessInfo) {
    finish_request(request, ProcessLookupResult::Found(info));
}

struct SystemBackend;

impl ProcessLookupBackend for SystemBackend {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>> {
        vague_platform::socket_process::lookup_socket_processes(queries)
    }
}

#[cfg(test)]
#[path = "process_lookup_test.rs"]
mod tests;
