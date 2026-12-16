// 主页数据刷新与轻量状态转换。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::app::config;
use crate::clash::{api, core, stream};
use crate::controller::common::business;
use crate::{MainWindow, platform};
use slint::winit_030::WinitWindowAccessor;
use slint::{ComponentHandle, Timer};

use super::home_metrics::{bind_version_update, fmt_mb, metrics_sampler};

const HOME_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

static HOME_STATIC_STATE: OnceLock<Mutex<crate::controller::common::ui::CoreRefreshState>> =
    OnceLock::new();

fn home_static_state() -> &'static Mutex<crate::controller::common::ui::CoreRefreshState> {
    HOME_STATIC_STATE
        .get_or_init(|| Mutex::new(crate::controller::common::ui::CoreRefreshState::default()))
}

struct CoreUpgradeGuard {
    active: Arc<AtomicBool>,
}

impl CoreUpgradeGuard {
    fn try_acquire(active: Arc<AtomicBool>) -> Option<Self> {
        active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self { active })
    }
}

impl Drop for CoreUpgradeGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

fn next_core_upgrade_operation(sequence: &AtomicU64) -> u64 {
    sequence
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
        .max(1)
}

fn is_latest_core_upgrade(sequence: &AtomicU64, operation: u64) -> bool {
    sequence.load(Ordering::Acquire) == operation
}

pub(super) fn home_is_visible(window: &MainWindow) -> bool {
    home_page_is_active(window.global::<crate::AppState>().get_current_page())
        && window.window().is_visible()
}

fn show_home_error_toast(
    weak: slint::Weak<MainWindow>,
    context: &'static str,
    message: String,
    reveal_window: bool,
) {
    crate::controller::common::ui::invoke_ui(&weak, context, move |window| {
        if reveal_window {
            window.global::<crate::AppState>().set_current_page(0);
            if let Err(error) = window.show() {
                crate::log::error(format_args!("显示错误提示窗口失败：{error}"));
            } else {
                crate::controller::common::ui::set_main_window_visible(true);
                crate::controller::speed_stats::on_window_shown();
            }
            window
                .window()
                .with_winit_window(|winit_window| winit_window.focus_window());
        }
        crate::controller::common::ui::show_toast(&window, &message, crate::ToastVariant::Error);
    });
}

pub(crate) fn show_tun_device_name_conflict(weak: slint::Weak<MainWindow>) {
    show_home_error_toast(
        weak,
        "投递TUN冲突提示失败",
        business::TUN_DEVICE_NAME_CONFLICT_MESSAGE.to_string(),
        true,
    );
}

pub(crate) fn show_system_proxy_error(
    weak: slint::Weak<MainWindow>,
    message: String,
    reveal_window: bool,
) {
    show_home_error_toast(weak, "投递系统代理错误提示失败", message, reveal_window);
}

pub(crate) fn bind_callbacks(window: &MainWindow, root: PathBuf, start: Instant, timer: &Timer) {
    let home = window.global::<crate::HomeModel>();
    home.set_platform_name(platform::platform_name().into());
    home.set_client_version(env!("CARGO_PKG_VERSION").into());
    bind_ui_updates(window);
    bind_mode_and_proxy(window, root.clone());
    bind_core(window, root, start);
    bind_version_update(window);
    bind_timer(window, timer, start);
}

fn bind_ui_updates(window: &MainWindow) {
    let weak = window.as_weak();
    crate::controller::common::ui::spawn_status_event_listener(move |event| {
        crate::controller::common::ui::invoke_ui(
            &weak,
            "投递主页状态更新失败",
            move |window| apply_ui_update(&window, event),
        );
    });
}

fn apply_ui_update(window: &MainWindow, update: crate::controller::common::ui::AppStatusEvent) {
    use crate::controller::common::ui::AppStatusEvent;

    let home = window.global::<crate::HomeModel>();
    match update {
        AppStatusEvent::OutboundMode(core_state, mode) => {
            if core_state.is_current() {
                home.set_outbound_mode(outbound_mode_label(&mode).into());
            }
        }
        AppStatusEvent::SystemProxy(enabled) => {
            home.set_system_proxy(enabled);
        }
        AppStatusEvent::TunProxy(enabled) => {
            home.set_tun_proxy(enabled);
        }
        AppStatusEvent::CoreState(state) => {
            refresh_static(window.as_weak(), state, false);
        }
    }
}

fn outbound_mode_label(mode: &str) -> &'static str {
    match mode {
        "rule" => "规则模式",
        "global" => "全局模式",
        "direct" => "直连模式",
        _ => "—",
    }
}

fn bind_mode_and_proxy(window: &MainWindow, root: PathBuf) {
    window.global::<crate::HomeModel>().on_change_mode(|index| {
        let mode = match index {
            0 => "rule",
            1 => "global",
            2 => "direct",
            _ => return,
        };
        business::set_mode(mode);
    });
    window.global::<crate::HomeModel>().on_copy_env(|index| {
        let terminal = match index {
            0 => business::Terminal::PowerShell,
            1 => business::Terminal::Cmd,
            2 => business::Terminal::Bash,
            _ => return,
        };
        business::copy_proxy_env(terminal);
    });
    let proxy_weak = window.as_weak();
    window
        .global::<crate::HomeModel>()
        .on_toggle_system_proxy(move || {
            let weak = proxy_weak.clone();
            business::toggle_system_proxy(move |error| {
                show_system_proxy_error(weak, error, false);
            });
        });
    let weak = window.as_weak();
    window.global::<crate::HomeModel>().on_toggle_tun(move || {
        let weak = weak.clone();
        business::toggle_tun(root.clone(), move || show_tun_device_name_conflict(weak));
    });
}

fn bind_core(window: &MainWindow, root: PathBuf, start: Instant) {
    let weak = window.as_weak();
    let upgrade_active = Arc::new(AtomicBool::new(false));
    let upgrade_operation = Arc::new(AtomicU64::new(0));
    window.global::<crate::HomeModel>().on_restart_core({
        let root = root.clone();
        move || {
            let root = root.clone();
            crate::runtime::spawn_blocking(move || {
                if let Err(error) = core::restart_core(&root) {
                    crate::log::error(format_args!("重启 clash 核心失败: {error}"));
                }
            });
        }
    });
    window.global::<crate::HomeModel>().on_update_core({
        let weak = weak.clone();
        let upgrade_active = upgrade_active.clone();
        let upgrade_operation = upgrade_operation.clone();
        move || {
            let Some(guard) = CoreUpgradeGuard::try_acquire(upgrade_active.clone()) else {
                return;
            };
            let operation = next_core_upgrade_operation(&upgrade_operation);
            let request_core_state = *crate::event::subscribe_core_state().borrow();
            if let Some(window) = weak.upgrade() {
                window.global::<crate::HomeModel>().set_core_updating(true);
            }
            let weak = weak.clone();
            let upgrade_operation = upgrade_operation.clone();
            let task_start = start;
            crate::runtime::spawn_task(async move {
                let _guard = guard;
                let update_error = match api::upgrade().await {
                    Ok(()) => {
                        crate::log::info(format_args!("Clash 核心更新成功"));
                        None
                    }
                    Err(error) => {
                        crate::log::error(format_args!("更新 clash 核心失败: {error}"));
                        Some(format!("更新核心失败：{error}"))
                    }
                };
                if let Err(error) = slint::invoke_from_event_loop(move || {
                    if let Some(window) = weak.upgrade() {
                        let is_latest_operation =
                            is_latest_core_upgrade(&upgrade_operation, operation);
                        if is_latest_operation {
                            window.global::<crate::HomeModel>().set_core_updating(false);
                        }
                        if !is_latest_operation || !request_core_state.is_current() {
                            return;
                        }
                        if let Some(error) = update_error {
                            crate::controller::common::ui::show_toast(
                                &window,
                                &error,
                                crate::ToastVariant::Error,
                            );
                        }
                        refresh_explicit(&window, &task_start);
                    }
                }) {
                    crate::log::error(format_args!("投递核心更新刷新任务失败：{error}"));
                }
            });
        }
    });
}

fn home_page_is_active(page: i32) -> bool {
    page == 0
}

fn bind_timer(window: &MainWindow, timer: &Timer, start: Instant) {
    let weak = window.as_weak();
    timer.start(
        slint::TimerMode::Repeated,
        HOME_REFRESH_INTERVAL,
        move || {
            if let Some(window) = weak.upgrade()
                && home_is_visible(&window)
            {
                refresh_dynamic(&window, &start);
            }
        },
    );
}

/// 运行时长格式化为 H:MM:SS。
fn format_uptime(duration: Duration) -> String {
    let total = duration.as_secs();
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    format!("{hours}:{minutes:02}:{seconds:02}")
}

/// 刷新可见首页每秒变化的指标，不执行 HTTP 或全系统扫描。
pub fn refresh_dynamic(main_window: &MainWindow, start: &Instant) {
    if !home_is_visible(main_window) {
        return;
    }
    let core_state = *crate::event::subscribe_core_state().borrow();
    let home = main_window.global::<crate::HomeModel>();
    let core_memory = match stream::latest_memory() {
        Ok(Some(snapshot)) => fmt_mb(snapshot.inuse),
        Ok(None) => "—".to_string(),
        Err(error) => {
            crate::log::error(format_args!("读取核心内存快照失败：{error}"));
            "—".to_string()
        }
    };
    if core_state.is_current() {
        home.set_core_mem(core_memory.into());
    }
    home.set_uptime(format_uptime(start.elapsed()).into());
    metrics_sampler().request(main_window.as_weak());
}

/// 异步刷新核心版本、模式和代理地址，过期响应不会覆盖新会话。
fn refresh_static(weak: slint::Weak<MainWindow>, core_state: crate::event::CoreState, force: bool) {
    if !core_state.is_current() {
        return;
    }
    let request = {
        let mut state = crate::controller::common::ui::lock_unpoisoned(home_static_state());
        state.begin(core_state, force)
    };

    let Some(token) = request else {
        return;
    };
    if !core_state.running {
        apply_static_ui(
            weak,
            core_state,
            token,
            "-".to_string(),
            "-".to_string(),
            "-".to_string(),
        );
        return;
    }

    crate::runtime::spawn_task(async move {
        let version_result = api::get_version().await;
        let mut success = true;
        let mode_str = business::outbound_mode_str();
        let outbound_mode = outbound_mode_label(mode_str).to_string();
        if core_state.is_current() {
            crate::event::publish_outbound_mode(mode_str, core_state);
        }
        let mut proxy_address = "-".to_string();
        let mut core_version = "-".to_string();

        match version_result {
            Ok(version) => core_version = version.version,
            Err(error) => {
                success = false;
                crate::log::error(format_args!("获取核心版本失败：{error}"));
            }
        }
        match business::proxy_endpoint_from_settings(&config::get().settings.proxy) {
            Err(error) => {
                success = false;
                crate::log::error(format_args!("解析首页代理地址失败：{error}"));
            }
            Ok(endpoint) => {
                proxy_address = business::proxy_address(&endpoint).unwrap_or("-".to_string())
            }
        }

        let current = {
            let mut state = crate::controller::common::ui::lock_unpoisoned(home_static_state());
            state.finish(token, core_state, success)
        };
        if !current {
            return;
        }
        apply_static_ui(
            weak,
            core_state,
            token,
            core_version,
            outbound_mode,
            proxy_address,
        );
    });
}

fn apply_static_ui(
    weak: slint::Weak<MainWindow>,
    core_state: crate::event::CoreState,
    token: u64,
    core_version: String,
    outbound_mode: String,
    proxy_address: String,
) {
    crate::controller::common::ui::invoke_ui(
        &weak,
        "投递首页静态刷新任务失败",
        move |window| {
            let current = crate::controller::common::ui::lock_unpoisoned(home_static_state());
            if !current.matches_active(token, core_state) {
                return;
            }
            drop(current);
            let home = window.global::<crate::HomeModel>();
            home.set_core_version(core_version.into());
            home.set_outbound_mode(outbound_mode.into());
            home.set_proxy_address(proxy_address.into());
            home.set_core_running(core_state.running);

            home.set_system_proxy(business::system_proxy_active());
            home.set_tun_proxy(business::tun_proxy_active());
        },
    );
}

/// 页面进入时只刷新动态指标，核心静态数据由核心状态事件加载。
pub fn refresh(main_window: &MainWindow, start: &Instant) {
    refresh_dynamic(main_window, start);
}

/// 用户明确要求刷新首页核心数据时执行强制刷新。
fn refresh_explicit(main_window: &MainWindow, start: &Instant) {
    refresh_dynamic(main_window, start);
    let core_state = *crate::event::subscribe_core_state().borrow();
    refresh_static(main_window.as_weak(), core_state, true);
}

#[cfg(test)]
#[path = "home_test.rs"]
mod tests;
