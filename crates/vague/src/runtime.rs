use std::any::Any;
use std::panic;
use std::sync::OnceLock;

use tokio::runtime::{Builder, Runtime};

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

// 共享运行时的异步工作线程数，覆盖应用的少量长期 I/O 任务。
const RUNTIME_WORKER_THREADS: usize = 2;
// 共享运行时的阻塞任务线程上限，避免桌面端长期保留过大的线程池。
const RUNTIME_MAX_BLOCKING_THREADS: usize = 8;

#[expect(
    clippy::panic,
    reason = "共享 Tokio 运行时初始化失败无法继续运行"
)]
fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        install_panic_hook();
        Builder::new_multi_thread()
            .worker_threads(RUNTIME_WORKER_THREADS)
            .max_blocking_threads(RUNTIME_MAX_BLOCKING_THREADS)
            .enable_all()
            .build()
            .unwrap_or_else(|error| {
                crate::log::error(format_args!("创建 Tokio 运行时失败：{error}"));
                panic!("创建 Tokio 运行时失败：{error}");
            })
    })
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    if let Some(message) = payload.downcast_ref::<&str>() {
        message
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message
    } else {
        "未知 panic"
    }
}

fn install_panic_hook() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        let message = panic_message(info.payload());
        if let Some(location) = info.location() {
            crate::log::error(format_args!(
                "应用发生 panic：{message}（{}:{}）",
                location.file(),
                location.line()
            ));
        } else {
            crate::log::error(format_args!("应用发生 panic：{message}"));
        }
        previous(info);
    }));
}

/// 在共享运行时上阻塞执行异步任务。
pub fn block<F: std::future::Future>(future: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(future),
        Err(_) => runtime().block_on(future),
    }
}

/// 返回共享 Tokio 运行时的克隆句柄（供非 Tokio 主线程显式传参）。
pub(crate) fn handle() -> tokio::runtime::Handle {
    runtime().handle().clone()
}

/// 将异步任务提交到共享运行时。
pub fn spawn_task<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    runtime().spawn(future)
}

/// 将阻塞任务提交到共享运行时的阻塞任务池。
pub fn spawn_blocking<F, R>(task: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    runtime().spawn_blocking(task)
}
