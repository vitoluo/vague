// 控制器公共 UI 与线程/数据同步辅助：锁、Toast、事件循环调度、VecModel  Diff、字节格式化与流记录器。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};
use tokio::sync::{mpsc, watch};

use crate::event::CoreState;
use crate::{AppState, MainWindow, ToastVariant};

pub(crate) type UiNotifier = Arc<dyn Fn() + Send + Sync>;

static MAIN_WINDOW_VISIBLE: AtomicBool = AtomicBool::new(false);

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
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 向全局单一 Toaster 展示提示消息。
pub(crate) fn show_toast(window: &MainWindow, message: &str, variant: ToastVariant) {
    let app = window.global::<AppState>();
    app.set_toast_message(message.to_string().into());
    app.set_toast_variant(variant);
    app.set_toast_visible(true);
}

/// 统一把闭包投递到 Slint UI 线程执行，失败时记录统一格式的错误日志。
pub(crate) fn invoke_ui(
    weak: &Weak<MainWindow>,
    context: &'static str,
    f: impl FnOnce(MainWindow) + Send + 'static,
) {
    let weak = weak.clone();
    if let Err(error) = slint::invoke_from_event_loop(move || {
        if let Some(window) = weak.upgrade() {
            f(window);
        }
    }) {
        crate::log::error(format_args!("{context}：{error}"));
    }
}

/// 以原地 diff 更新已拿到的 `&VecModel<T>`，避免整表重建和额外克隆。
pub(crate) fn sync_vec_model_in_place<T>(vec_model: &VecModel<T>, items: Vec<T>)
where
    T: PartialEq + Clone + 'static,
{
    let target_len = items.len();
    let common_len = vec_model.row_count().min(target_len);
    let mut iter = items.into_iter();
    for (index, next) in (0..common_len).zip(iter.by_ref()) {
        if vec_model.row_data(index).as_ref() != Some(&next) {
            vec_model.set_row_data(index, next);
        }
    }
    while vec_model.row_count() > target_len {
        vec_model.remove(vec_model.row_count() - 1);
    }
    for item in iter {
        vec_model.push(item);
    }
}

/// 以原地 diff 更新 `ModelRc<T>`，避免整表重建和额外克隆。
pub(crate) fn sync_vec_model<T>(model: &ModelRc<T>, items: Vec<T>)
where
    T: PartialEq + Clone + 'static,
{
    if let Some(vec_model) = model.as_any().downcast_ref::<VecModel<T>>() {
        sync_vec_model_in_place(vec_model, items);
    }
}

/// 格式化累计流量或内存字节数：B / KB / MB / GB。
pub fn format_bytes(bytes: u64) -> String {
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
pub fn format_rate(bytes_per_second: f64) -> String {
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
pub struct StreamRecorder<S> {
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
    pub fn state(&self) -> Arc<Mutex<S>> {
        Arc::clone(&self.state)
    }

    pub fn set_notifier(&self, notifier: UiNotifier) {
        *lock_unpoisoned(&self.notifier) = Some(notifier);
    }

    pub fn notify(&self) {
        let notifier = lock_unpoisoned(&self.notifier).clone();
        if let Some(notifier) = notifier {
            notifier();
        }
    }
}

/// 将流记录器绑定到指定导航页：仅当窗口位于 `page_index` 时合并投递 UI 刷新。
pub(crate) fn attach_recorder_page<S>(
    recorder: &StreamRecorder<S>,
    weak: Weak<MainWindow>,
    page_index: i32,
    sync: fn(&MainWindow, &Arc<Mutex<S>>),
) where
    S: Send + 'static,
{
    let state = recorder.state();
    let callback_state = Arc::clone(&state);
    let callback_weak = weak.clone();
    let pending = Arc::new(AtomicBool::new(false));
    recorder.set_notifier(Arc::new(move || {
        if pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let state = Arc::clone(&callback_state);
        let weak = callback_weak.clone();
        let event_pending = Arc::clone(&pending);
        if slint::invoke_from_event_loop(move || {
            if let Some(window) = weak.upgrade()
                && window.global::<AppState>().get_current_page() == page_index
            {
                sync(&window, &state);
            }
            event_pending.store(false, Ordering::Release);
        })
        .is_err()
        {
            pending.store(false, Ordering::Release);
        }
    }));
    if let Some(window) = weak.upgrade() {
        sync(&window, &state);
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

/// 启动通用流记录器，统一处理 `CoreState` 变更、数据接收及可选 UI 通知防抖窗口。
pub(crate) fn start_stream_recorder<S, U>(
    initial_state: S,
    mut receiver: mpsc::Receiver<U>,
    mut core_state: watch::Receiver<CoreState>,
    debounce: Option<Duration>,
    mut on_core_change: impl FnMut(&Arc<Mutex<S>>, CoreState, bool) + Send + 'static,
    mut on_update: impl FnMut(&Arc<Mutex<S>>, CoreState, U) -> bool + Send + 'static,
) -> StreamRecorder<S>
where
    S: Send + 'static,
    U: Send + 'static,
{
    let recorder = StreamRecorder {
        state: Arc::new(Mutex::new(initial_state)),
        notifier: Arc::new(Mutex::new(None)),
    };
    let worker = recorder.clone();
    crate::runtime::spawn_task(async move {
        let mut current_core_state = *core_state.borrow_and_update();
        on_core_change(&worker.state, current_core_state, false);
        loop {
            let first = tokio::select! {
                biased;
                result = core_state.changed() => {
                    if result.is_err() {
                        return;
                    }
                    if sync_watch_core_state(
                        &mut current_core_state,
                        &mut core_state,
                        &worker.state,
                        &mut on_core_change,
                    ) {
                        worker.notify();
                    }
                    continue;
                }
                update = receiver.recv() => {
                    let Some(update) = update else {
                        return;
                    };
                    update
                }
            };

            let mut accepted = sync_watch_core_state(
                &mut current_core_state,
                &mut core_state,
                &worker.state,
                &mut on_core_change,
            );
            let updated = on_update(&worker.state, current_core_state, first);
            let Some(window) = debounce else {
                if accepted || updated {
                    worker.notify();
                }
                continue;
            };

            accepted |= updated;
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
                        if sync_watch_core_state(
                            &mut current_core_state,
                            &mut core_state,
                            &worker.state,
                            &mut on_core_change,
                        ) {
                            accepted = true;
                        }
                    }
                    result = tokio::time::timeout_at(deadline, receiver.recv()) => {
                        match result {
                            Ok(Some(update)) => {
                                accepted |= sync_watch_core_state(
                                    &mut current_core_state,
                                    &mut core_state,
                                    &worker.state,
                                    &mut on_core_change,
                                );
                                accepted |= on_update(&worker.state, current_core_state, update);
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

/// 首页与托盘共用的状态订阅事件。
pub(crate) enum AppStatusEvent {
    OutboundMode(CoreState, String),
    SystemProxy(bool),
    TunProxy(bool),
    CoreState(CoreState),
}

/// 首页与托盘共用的核心数据请求去重状态机。
#[derive(Debug, Default)]
pub(crate) struct CoreRefreshState {
    pub(crate) core_state: CoreState,
    pub(crate) loaded_revision: Option<crate::event::CoreRevision>,
    pub(crate) loading_revision: Option<crate::event::CoreRevision>,
    pub(crate) request_token: u64,
}

impl CoreRefreshState {
    fn next_token(&mut self) -> u64 {
        self.request_token = self.request_token.wrapping_add(1).max(1);
        self.request_token
    }

    pub(crate) fn begin(&mut self, core_state: CoreState, force: bool) -> Option<u64> {
        let revision = core_state.revision();
        if self.core_state != core_state {
            self.core_state = core_state;
            self.loaded_revision = None;
            self.loading_revision = None;
        }
        if !core_state.running {
            self.loaded_revision = None;
            self.loading_revision = None;
            Some(self.next_token())
        } else if !force
            && (self.loaded_revision == Some(revision) || self.loading_revision == Some(revision))
        {
            None
        } else {
            let token = self.next_token();
            self.loading_revision = Some(revision);
            Some(token)
        }
    }

    pub(crate) fn finish(&mut self, token: u64, core_state: CoreState, success: bool) -> bool {
        let revision = core_state.revision();
        if self.request_token != token
            || self.core_state != core_state
            || self.loading_revision != Some(revision)
            || !core_state.is_current()
        {
            return false;
        }
        self.loading_revision = None;
        self.loaded_revision = success.then_some(revision);
        true
    }

    pub(crate) fn matches_active(&self, token: u64, core_state: CoreState) -> bool {
        self.request_token == token && self.core_state == core_state && core_state.is_current()
    }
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
