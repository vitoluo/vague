// 无头 UI 事件桥接：全局命令通道、Toast、窗口可见性、字节格式化、核心请求去重与通用流记录器。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::notification::Notification;
use gpui_kit::{App, Window};
use tokio::sync::{mpsc, watch};

use crate::event::CoreState;

pub(crate) type UiNotifier = Arc<dyn Fn() + Send + Sync>;

static MAIN_WINDOW_VISIBLE: AtomicBool = AtomicBool::new(false);
static UI_COMMAND_TX: OnceLock<Mutex<Option<mpsc::UnboundedSender<UiCommand>>>> = OnceLock::new();

/// Toast 提示语义级别。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ToastKind {
    Success,
    Warning,
    Error,
}

/// 后台 `Send` 任务向 GPUI 前台线程投递的命令。
#[derive(Clone, Debug)]
pub(crate) enum UiCommand {
    ShowToast { message: String, kind: ToastKind },
    ActivateMainWindow,
    Quit,
}

/// 初始化或替换前台命令通道，供后台 `Send` 回调安全发信号。
pub(crate) fn init_command_channel() -> mpsc::UnboundedReceiver<UiCommand> {
    let (tx, rx) = mpsc::unbounded_channel();
    let slot = UI_COMMAND_TX.get_or_init(|| Mutex::new(None));
    *lock_unpoisoned(slot) = Some(tx);
    rx
}

/// 从任意线程向前台投递一条 UI 命令。
pub(crate) fn send_command(command: UiCommand) {
    let Some(slot) = UI_COMMAND_TX.get() else {
        return;
    };
    let sender = lock_unpoisoned(slot).clone();
    if let Some(tx) = sender {
        let _ = tx.send(command);
    }
}

/// 从后台任务请求前台展示 Toast。
pub(crate) fn emit_toast(message: impl Into<String>, kind: ToastKind) {
    send_command(UiCommand::ShowToast {
        message: message.into(),
        kind,
    });
}

/// 从后台任务请求前台激活或重建主窗口。
pub(crate) fn emit_activate_main_window() {
    send_command(UiCommand::ActivateMainWindow);
}

/// 从后台任务请求前台退出应用事件循环。
pub(crate) fn emit_quit() {
    send_command(UiCommand::Quit);
}

/// 记录主窗口当前是否可见，用于后台高频流按需跳过无效 UI 计算。
pub(crate) fn set_main_window_visible(visible: bool) {
    MAIN_WINDOW_VISIBLE.store(visible, Ordering::Release);
}

pub(crate) fn is_main_window_visible() -> bool {
    MAIN_WINDOW_VISIBLE.load(Ordering::Acquire)
}

/// 获取互斥锁，即使锁中毒也继续恢复内部状态避免级联 panic。
pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 在指定窗口上展示一条 gpui-kit 通知 Toast。
pub(crate) fn show_toast(window: &mut Window, cx: &mut App, message: &str, kind: ToastKind) {
    let notification = match kind {
        ToastKind::Success => Notification::success(message.to_string()),
        ToastKind::Warning => Notification::warning(message.to_string()),
        ToastKind::Error => Notification::error(message.to_string()),
    };
    window.push_notification(notification, cx);
}

/// 格式化累计流量或内存字节数：B / KB / MB / GB。
pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1024.0 / 1024.0 / 1024.0)
    }
}

/// 格式化传输速率：B/s / KB/s / MB/s。
pub(crate) fn format_rate(bytes_per_second: f64) -> String {
    let bytes_per_second = bytes_per_second.max(0.0);
    if bytes_per_second < 1024.0 {
        format!("{bytes_per_second:.0} B/s")
    } else if bytes_per_second < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", bytes_per_second / 1024.0)
    } else {
        format!("{:.2} MB/s", bytes_per_second / 1024.0 / 1024.0)
    }
}

/// 连接流与日志流共用的后台记录器句柄。
pub(crate) struct StreamRecorder<S> {
    state: Arc<Mutex<S>>,
    notifier: Arc<Mutex<Option<UiNotifier>>>,
}

impl<S> Clone for StreamRecorder<S> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            notifier: Arc::clone(&self.notifier),
        }
    }
}

impl<S> StreamRecorder<S> {
    pub(crate) fn state(&self) -> Arc<Mutex<S>> {
        Arc::clone(&self.state)
    }

    pub(crate) fn set_notifier(&self, notifier: UiNotifier) {
        *lock_unpoisoned(&self.notifier) = Some(notifier);
    }

    pub(crate) fn notify(&self) {
        let notifier = lock_unpoisoned(&self.notifier).clone();
        if let Some(notifier) = notifier {
            notifier();
        }
    }
}

fn sync_watch_core_state<S>(
    current: &mut CoreState,
    receiver: &mut watch::Receiver<CoreState>,
    state: &Arc<Mutex<S>>,
    on_core_change: &mut impl FnMut(&Arc<Mutex<S>>, CoreState, bool),
) -> bool {
    let next = *receiver.borrow_and_update();
    if *current == next {
        return false;
    }
    let lifecycle_changed = !current.same_lifecycle(next);
    *current = next;
    on_core_change(state, next, lifecycle_changed);
    true
}

fn spawn_stream_task(future: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    } else {
        crate::runtime::spawn_task(future);
    }
}

enum StreamChannel<U> {
    Mpsc(mpsc::Receiver<U>),
    Broadcast {
        label: &'static str,
        receiver: tokio::sync::broadcast::Receiver<U>,
    },
}

impl<U: Clone> StreamChannel<U> {
    async fn recv(&mut self) -> Option<U> {
        match self {
            Self::Mpsc(rx) => rx.recv().await,
            Self::Broadcast { label, receiver } => loop {
                match receiver.recv().await {
                    Ok(item) => return Some(item),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
                        crate::log::warning(format_args!(
                            "{label}广播通道溢出，已跳过 {dropped} 条事件"
                        ));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            },
        }
    }
}

fn spawn_stream_recorder<S, U>(
    initial_state: S,
    mut channel: StreamChannel<U>,
    mut core_state: watch::Receiver<CoreState>,
    debounce: Option<Duration>,
    mut on_core_change: impl FnMut(&Arc<Mutex<S>>, CoreState, bool) + Send + 'static,
    mut on_update: impl FnMut(&Arc<Mutex<S>>, CoreState, U) -> bool + Send + 'static,
) -> StreamRecorder<S>
where
    S: Send + 'static,
    U: Clone + Send + 'static,
{
    let recorder = StreamRecorder {
        state: Arc::new(Mutex::new(initial_state)),
        notifier: Arc::new(Mutex::new(None)),
    };
    let worker = recorder.clone();
    spawn_stream_task(async move {
        let mut current = *core_state.borrow_and_update();
        on_core_change(&worker.state, current, false);
        loop {
            let first = tokio::select! {
                biased;
                result = core_state.changed() => {
                    if result.is_err() {
                        return;
                    }
                    if sync_watch_core_state(&mut current, &mut core_state, &worker.state, &mut on_core_change) {
                        worker.notify();
                    }
                    continue;
                }
                recv = channel.recv() => match recv {
                    Some(update) => update,
                    None => return,
                }
            };
            let mut accepted = sync_watch_core_state(&mut current, &mut core_state, &worker.state, &mut on_core_change)
                | on_update(&worker.state, current, first);
            if let Some(window) = debounce {
                let deadline = tokio::time::Instant::now() + window;
                loop {
                    tokio::select! {
                        biased;
                        result = core_state.changed() => {
                            if result.is_err() {
                                if accepted {
                                    worker.notify();
                                }
                                return;
                            }
                            accepted |= sync_watch_core_state(
                                &mut current,
                                &mut core_state,
                                &worker.state,
                                &mut on_core_change,
                            );
                        }
                        result = tokio::time::timeout_at(deadline, channel.recv()) => match result {
                            Ok(Some(update)) => {
                                accepted |= sync_watch_core_state(
                                    &mut current,
                                    &mut core_state,
                                    &worker.state,
                                    &mut on_core_change,
                                );
                                accepted |= on_update(&worker.state, current, update);
                            }
                            Ok(None) => {
                                if accepted {
                                    worker.notify();
                                }
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            if accepted {
                worker.notify();
            }
        }
    });
    recorder
}

/// 启动直接消费 `broadcast::Receiver` 的通用流记录器，消除多余 `mpsc` 桥接任务。
pub(crate) fn start_broadcast_stream_recorder<S, U>(
    label: &'static str,
    initial_state: S,
    receiver: tokio::sync::broadcast::Receiver<U>,
    core_state: watch::Receiver<CoreState>,
    on_core_change: impl FnMut(&Arc<Mutex<S>>, CoreState, bool) + Send + 'static,
    on_update: impl FnMut(&Arc<Mutex<S>>, CoreState, U) -> bool + Send + 'static,
) -> StreamRecorder<S>
where
    S: Send + 'static,
    U: Clone + Send + 'static,
{
    spawn_stream_recorder(
        initial_state,
        StreamChannel::Broadcast { label, receiver },
        core_state,
        None,
        on_core_change,
        on_update,
    )
}

/// 在阻塞线程池执行持久化闭包并拍平 `JoinError` 与业务错误。
pub(crate) async fn persist_blocking<F>(label: &str, task: F) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String> + Send + 'static,
{
    crate::runtime::spawn_blocking(task)
        .await
        .map_err(|error| format!("保存{label}任务失败：{error}"))?
        .map_err(|error| format!("{label}保存失败：{error}"))
}

/// 启动通用流记录器，统一处理 `CoreState` 变更、数据接收及可选 UI 通知防抖窗口。
pub(crate) fn start_stream_recorder<S, U>(
    initial_state: S,
    receiver: mpsc::Receiver<U>,
    core_state: watch::Receiver<CoreState>,
    debounce: Option<Duration>,
    on_core_change: impl FnMut(&Arc<Mutex<S>>, CoreState, bool) + Send + 'static,
    on_update: impl FnMut(&Arc<Mutex<S>>, CoreState, U) -> bool + Send + 'static,
) -> StreamRecorder<S>
where
    S: Send + 'static,
    U: Clone + Send + 'static,
{
    spawn_stream_recorder(
        initial_state,
        StreamChannel::Mpsc(receiver),
        core_state,
        debounce,
        on_core_change,
        on_update,
    )
}

/// 首页与托盘共用的状态订阅事件。
#[derive(Clone, Debug)]
pub(crate) enum AppStatusEvent {
    OutboundMode(CoreState, String),
    SystemProxy(bool),
    TunProxy(bool),
    CoreState(CoreState),
}

/// 统一监听出站模式、系统代理、TUN 与核心状态 4 个 watch 通道并分发事件。
pub(crate) fn spawn_status_event_listener(
    mut on_event: impl FnMut(AppStatusEvent) + Send + 'static,
) {
    let mut outbound_mode = crate::event::subscribe_outbound_mode();
    let mut system_proxy = crate::event::subscribe_system_proxy();
    let mut tun_proxy = crate::event::subscribe_tun_proxy();
    let mut core_state = crate::event::subscribe_core_state();
    // 控制器可能晚于初始状态发布才完成订阅，因此主动消费一次当前 CoreState。
    core_state.mark_changed();
    crate::runtime::spawn_task(async move {
        loop {
            let event = tokio::select! {
                result = outbound_mode.changed() => {
                    if result.is_err() {
                        return;
                    }
                    let (state, mode) = outbound_mode.borrow_and_update().clone();
                    AppStatusEvent::OutboundMode(state, mode)
                }
                result = system_proxy.changed() => {
                    if result.is_err() {
                        return;
                    }
                    AppStatusEvent::SystemProxy(*system_proxy.borrow_and_update())
                }
                result = tun_proxy.changed() => {
                    if result.is_err() {
                        return;
                    }
                    AppStatusEvent::TunProxy(*tun_proxy.borrow_and_update())
                }
                result = core_state.changed() => {
                    if result.is_err() {
                        return;
                    }
                    AppStatusEvent::CoreState(*core_state.borrow_and_update())
                }
            };
            on_event(event);
        }
    });
}
