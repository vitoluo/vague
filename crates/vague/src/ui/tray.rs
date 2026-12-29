// 系统托盘（gpui-tray）：4 色状态图标、动态勾选菜单、激活主界面与异步安全退出。

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::{App, Menu, MenuItem, actions};
use gpui_tray::{Icon, Tray};

use super::assets::{TRAY_ICON_SIZE, tray_icon_bytes};
use super::bridge::{self, AppStatusEvent, ToastKind};
use super::state::UiAppState;
use crate::service::{self as business, Terminal};

static QUIT_STARTED: AtomicBool = AtomicBool::new(false);
static EXIT_CLEANUP_DONE: AtomicBool = AtomicBool::new(false);

actions!(
    vague_tray,
    [
        ShowMain,
        CopyEnvPowerShell,
        CopyEnvCmd,
        CopyEnvBash,
        ModeRule,
        ModeGlobal,
        ModeDirect,
        ToggleSystemProxy,
        ToggleTun,
        QuitApp,
    ]
);

#[derive(Clone, Debug, Default)]
struct TrayMenuState {
    core_running: bool,
    mode: String,
    system_proxy: bool,
    tun_proxy: bool,
}

struct TrayHolder {
    tray: Tray,
    state: TrayMenuState,
}

thread_local! {
    static TRAY_HOLDER: RefCell<Option<TrayHolder>> = const { RefCell::new(None) };
}

/// 判断托盘退出后台清理是否已完成。
pub(crate) fn exit_cleanup_done() -> bool {
    EXIT_CLEANUP_DONE.load(Ordering::Acquire)
}

fn build_icon(system_proxy: bool, tun_proxy: bool) -> gpui_tray::Result<Icon> {
    let bytes = tray_icon_bytes(system_proxy, tun_proxy);
    let builder = Icon::from_rgba(bytes, TRAY_ICON_SIZE, TRAY_ICON_SIZE);
    #[cfg(target_os = "macos")]
    let builder = builder.scale_factor(f64::from(TRAY_ICON_SIZE) / 18.0);
    builder.build()
}

fn build_menu_items(state: &TrayMenuState) -> Vec<MenuItem> {
    let disabled = !state.core_running;
    vec![
        MenuItem::action("显示主界面", ShowMain),
        MenuItem::separator(),
        MenuItem::submenu(
            Menu::new("复制环境变量")
                .items(vec![
                    MenuItem::action("PowerShell", CopyEnvPowerShell).disabled(disabled),
                    MenuItem::action("CMD", CopyEnvCmd).disabled(disabled),
                    MenuItem::action("Bash", CopyEnvBash).disabled(disabled),
                ])
                .disabled(disabled),
        ),
        MenuItem::submenu(
            Menu::new("出站模式")
                .items(vec![
                    MenuItem::action("规则模式", ModeRule)
                        .checked(state.mode == "rule")
                        .disabled(disabled),
                    MenuItem::action("全局模式", ModeGlobal)
                        .checked(state.mode == "global")
                        .disabled(disabled),
                    MenuItem::action("直连模式", ModeDirect)
                        .checked(state.mode == "direct")
                        .disabled(disabled),
                ])
                .disabled(disabled),
        ),
        MenuItem::action("系统代理", ToggleSystemProxy)
            .checked(state.system_proxy)
            .disabled(disabled),
        MenuItem::action("TUN 代理", ToggleTun)
            .checked(state.tun_proxy)
            .disabled(disabled),
        MenuItem::separator(),
        MenuItem::action("退出", QuitApp),
    ]
}

fn apply_status_event(state: &mut TrayMenuState, update: AppStatusEvent) -> bool {
    match update {
        AppStatusEvent::OutboundMode(core_state, mode) => {
            if !core_state.is_current() {
                return false;
            }
            state.mode = mode;
            true
        }
        AppStatusEvent::SystemProxy(enabled) => {
            state.system_proxy = enabled;
            true
        }
        AppStatusEvent::TunProxy(enabled) => {
            state.tun_proxy = enabled;
            true
        }
        AppStatusEvent::CoreState(core_state) => {
            if !core_state.is_current() {
                return false;
            }
            state.core_running = core_state.running;
            if core_state.running {
                state.system_proxy = business::system_proxy_active();
                state.tun_proxy = business::tun_proxy_active();
            }
            true
        }
    }
}

fn refresh_tray(cx: &mut App, update: AppStatusEvent) {
    let maybe_tray = TRAY_HOLDER.with(|slot| {
        let mut guard = slot.borrow_mut();
        let holder = guard.as_mut()?;
        if !apply_status_event(&mut holder.state, update) {
            return None;
        }
        Some((
            holder.tray.clone(),
            holder.state.system_proxy,
            holder.state.tun_proxy,
        ))
    });
    let Some((tray, system_proxy, tun_proxy)) = maybe_tray else {
        return;
    };
    if let Ok(icon) = build_icon(system_proxy, tun_proxy)
        && let Err(error) = tray.set_icon(icon, cx)
    {
        crate::log::error(format_args!("更新托盘图标失败：{error}"));
    }
    if let Err(error) = tray.refresh_menu(cx) {
        crate::log::error(format_args!("刷新托盘菜单失败：{error}"));
    }
}

fn current_menu_state() -> TrayMenuState {
    TRAY_HOLDER.with(|slot| {
        slot.borrow()
            .as_ref()
            .map_or_default(|holder| holder.state.clone())
    })
}

fn hide_ui_for_exit(cx: &mut App) {
    bridge::set_main_window_visible(false);
    if let Some(handle) = cx.global_mut::<UiAppState>().main_window.take() {
        let _ = handle.update(cx, |_, window, _| {
            window.remove_window();
        });
    }
    let tray = TRAY_HOLDER.with(|slot| slot.borrow_mut().take().map(|h| h.tray));
    if let Some(tray) = tray {
        let _ = tray.close(cx);
    }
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
    crate::runtime::spawn_task(async move {
        cleanup().await;
        cleanup_done.store(true, Ordering::Release);
        notify_quit();
    });
    true
}

/// 触发安全异步退出：先隐藏窗口与托盘，清理代理与核心后退出 GPUI 事件循环。
pub(crate) fn quit(cx: &mut App) {
    begin_quit_with(
        &QUIT_STARTED,
        &EXIT_CLEANUP_DONE,
        || hide_ui_for_exit(cx),
        || async {
            if let Err(error) = business::clear_system_proxy_async().await {
                crate::log::error(format_args!("退出时清理系统代理失败：{error}"));
            }
            if let Err(error) = crate::clash::core::stop_core_async().await {
                crate::log::error(format_args!("停止 clash 核心失败：{error}"));
            }
        },
        bridge::emit_quit,
    );
}

fn register_actions(cx: &mut App) {
    cx.on_action(|_: &ShowMain, _| bridge::emit_activate_main_window());
    cx.on_action(|_: &CopyEnvPowerShell, _| business::copy_proxy_env(Terminal::PowerShell));
    cx.on_action(|_: &CopyEnvCmd, _| business::copy_proxy_env(Terminal::Cmd));
    cx.on_action(|_: &CopyEnvBash, _| business::copy_proxy_env(Terminal::Bash));
    cx.on_action(|_: &ModeRule, _| business::set_mode("rule"));
    cx.on_action(|_: &ModeGlobal, _| business::set_mode("global"));
    cx.on_action(|_: &ModeDirect, _| business::set_mode("direct"));
    cx.on_action(|_: &ToggleSystemProxy, _| {
        business::toggle_system_proxy(|error| {
            bridge::emit_toast(format!("系统代理操作失败：{error}"), ToastKind::Error);
        });
    });
    cx.on_action(|_: &ToggleTun, _| {
        business::toggle_tun(|| {
            bridge::emit_toast(business::TUN_DEVICE_NAME_CONFLICT_MESSAGE, ToastKind::Warning);
        });
    });
    cx.on_action(|_: &QuitApp, cx| quit(cx));
}

fn spawn_status_sync(cx: &App) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    bridge::spawn_status_event_listener(move |event| {
        let _ = tx.send(event);
    });
    cx.spawn(async move |cx| {
        while let Some(event) = rx.recv().await {
            cx.update(|cx| refresh_tray(cx, event));
        }
    })
    .detach();
}

/// 初始化原生系统托盘与全局托盘动作；创建失败时仅记日志并保持主界面可用。
pub(crate) fn init(cx: &mut App) {
    register_actions(cx);
    let icon = match build_icon(false, false) {
        Ok(icon) => icon,
        Err(error) => {
            crate::log::error(format_args!("创建托盘图标失败：{error}"));
            return;
        }
    };
    let tray = match Tray::builder()
        .icon(icon)
        .tooltip("vague")
        .on_activate(ShowMain)
        .menu(|_| build_menu_items(&current_menu_state()))
        .build(cx)
    {
        Ok(tray) => tray,
        Err(error) => {
            crate::log::error(format_args!("创建系统托盘失败，继续运行主界面：{error}"));
            return;
        }
    };
    TRAY_HOLDER.with(|slot| {
        *slot.borrow_mut() = Some(TrayHolder {
            tray,
            state: TrayMenuState::default(),
        });
    });
    spawn_status_sync(cx);
}

#[cfg(test)]
#[path = "tray_test.rs"]
mod tests;
