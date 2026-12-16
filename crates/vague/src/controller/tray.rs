use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use slint::ComponentHandle;

use crate::controller::common::business::{self, Terminal};
use crate::controller::common::ui::{self, AppStatusEvent};
use crate::controller::home;
use crate::{ClashTray, MainWindow};

static QUIT_STARTED: AtomicBool = AtomicBool::new(false);
static EXIT_CLEANUP_DONE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static WINDOW: RefCell<Option<slint::Weak<MainWindow>>> = const { RefCell::new(None) };
    static TRAY: RefCell<Option<slint::Weak<ClashTray>>> = const { RefCell::new(None) };
}

fn apply_ui_update(tray: &ClashTray, update: AppStatusEvent) {
    match update {
        AppStatusEvent::OutboundMode(core_state, mode) => {
            if core_state.is_current() {
                tray.set_rule_mode_checked(mode == "rule");
                tray.set_global_mode_checked(mode == "global");
                tray.set_direct_mode_checked(mode == "direct");
            }
        }
        AppStatusEvent::SystemProxy(enabled) => {
            tray.set_system_proxy(enabled);
        }
        AppStatusEvent::TunProxy(enabled) => {
            tray.set_tun_proxy(enabled);
        }
        AppStatusEvent::CoreState(core_state) => {
            if !core_state.is_current() {
                return;
            }
            tray.set_core_running(core_state.running);
            if core_state.running {
                tray.set_system_proxy(business::system_proxy_active());
                tray.set_tun_proxy(business::tun_proxy_active());
            }
        }
    }
}

fn listen_ui_updates(tray: slint::Weak<ClashTray>) {
    ui::spawn_status_event_listener(move |event| {
        let weak = tray.clone();
        if let Err(error) = slint::invoke_from_event_loop(move || {
            if let Some(tray) = weak.upgrade() {
                apply_ui_update(&tray, event);
            }
        }) {
            crate::log::error(format_args!("投递托盘状态更新失败：{error}"));
        }
    });
}

/// 显示主界面（经事件循环线程操作窗口）。
pub fn show_main() {
    let weak = WINDOW.with(|w| w.borrow().clone());
    if let Some(weak) = weak {
        crate::app::reveal_and_focus_window(weak);
    }
}

/// 判断托盘退出后台清理是否已完成。
pub(crate) fn exit_cleanup_done() -> bool {
    EXIT_CLEANUP_DONE.load(Ordering::Acquire)
}

fn hide_windows_for_exit() {
    WINDOW.with(|w| {
        if let Some(weak) = w.borrow().as_ref()
            && let Some(win) = weak.upgrade()
        {
            ui::set_main_window_visible(false);
            let _ = win.window().hide();
        }
    });
    TRAY.with(|t| {
        if let Some(weak) = t.borrow().as_ref()
            && let Some(tray) = weak.upgrade()
        {
            let _ = tray.hide();
        }
    });
}

fn begin_quit_with<F, Fut>(
    started: &'static AtomicBool,
    cleanup_done: &'static AtomicBool,
    hide_ui: impl FnOnce(),
    cleanup: F,
    notify_quit: impl FnOnce() + Send + 'static,
) -> bool
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    if started.swap(true, Ordering::AcqRel) {
        return false;
    }
    hide_ui();
    // 异步执行清理并在结束后退出事件循环，避免阻塞 Windows 托盘消息回调导致界面假死及 WM_SETTINGCHANGE 互锁。
    crate::runtime::spawn_task(async move {
        cleanup().await;
        cleanup_done.store(true, Ordering::Release);
        notify_quit();
    });
    true
}

/// 退出：立即隐藏界面并在后台停止核心、清理代理后退出事件循环。
pub fn quit() {
    begin_quit_with(
        &QUIT_STARTED,
        &EXIT_CLEANUP_DONE,
        hide_windows_for_exit,
        || async {
            if let Err(error) = business::clear_system_proxy_async().await {
                crate::log::error(format_args!("退出时清理系统代理失败：{error}"));
            }
            if let Err(error) = crate::clash::core::stop_core_async().await {
                crate::log::error(format_args!("停止 clash 核心失败：{error}"));
            }
        },
        || {
            let _ = slint::quit_event_loop();
        },
    );
}

/// 初始化 Slint 系统托盘。托盘不可用时仍保留主界面状态同步能力。
pub fn init(root: PathBuf, window: slint::Weak<MainWindow>, tray: Option<&ClashTray>) {
    WINDOW.with(|value| *value.borrow_mut() = Some(window.clone()));

    let Some(tray) = tray else {
        TRAY.with(|value| *value.borrow_mut() = None);
        return;
    };
    TRAY.with(|value| *value.borrow_mut() = Some(tray.as_weak()));

    listen_ui_updates(tray.as_weak());
    tray.on_show_main(show_main);
    tray.on_copy_env(|index| match index {
        0 => business::copy_proxy_env(Terminal::PowerShell),
        1 => business::copy_proxy_env(Terminal::Cmd),
        2 => business::copy_proxy_env(Terminal::Bash),
        _ => crate::log::error(format_args!("未知的终端类型索引：{index}")),
    });
    tray.on_change_mode(|mode| business::set_mode(mode.as_str()));
    let proxy_window = window.clone();
    tray.on_toggle_system_proxy(move || {
        let weak = proxy_window.clone();
        business::toggle_system_proxy(move |error| {
            home::show_system_proxy_error(weak, error, true);
        });
    });
    tray.on_toggle_tun(move || {
        let weak = window.clone();
        business::toggle_tun(root.clone(), move || {
            home::show_tun_device_name_conflict(weak);
        });
    });
    tray.on_quit(quit);
}

#[cfg(test)]
#[path = "tray_test.rs"]
mod tests;
