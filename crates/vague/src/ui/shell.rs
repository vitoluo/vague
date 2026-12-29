// 应用窗口壳层：无边框主窗口、200px 侧栏导航、120px 速率面板、主题监听与生命周期兜底清理。

use std::path::PathBuf;

use gpui_kit::assets::IconName;
use gpui_kit::component::sidebar::{
    Sidebar, SidebarCollapsible, SidebarMenu, SidebarMenuItem,
};
use gpui_kit::component::{ActiveTheme as _, TitleBar, h_flex, v_flex, window_corner_radii};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, Bounds, Context, Entity, InteractiveElement as _,
    IntoElement, MouseButton, ParentElement as _, QuitMode, Render,
    Styled as _, Window, WindowBounds, WindowOptions, div, px,
    size,
};

use super::assets::AppAssets;
use super::bootstrap::BootstrapEnv;
use super::bridge::{self, ToastKind, UiCommand};
use super::pages::{config as config_page, connections, home, logs, proxy, rules, settings};
use super::speed_stats::{self, SpeedStatsFeed, SpeedStatsView};
use super::state::{
    PAGE_CONFIG, PAGE_CONNECTIONS, PAGE_HOME, PAGE_LOGS, PAGE_PROXY, PAGE_RULES, PAGE_SETTINGS,
    UiAppState,
};
use super::theme;
use super::tray;
use crate::clash::{core, stream};
use crate::config::app_config::{self as config, ThemeMode};
use crate::service as business;
use crate::single_instance::{self, SingleInstanceSlot};

const MIN_WINDOW_WIDTH: f32 = 900.0;
const MIN_WINDOW_HEIGHT: f32 = 600.0;
pub(crate) const SIDEBAR_WIDTH: f32 = 200.0;

const NAV_ITEMS: &[(usize, &str, IconName)] = &[
    (PAGE_HOME, "主页", IconName::House),
    (PAGE_PROXY, "代理", IconName::Globe),
    (PAGE_RULES, "规则", IconName::List),
    (PAGE_CONFIG, "配置", IconName::FileText),
    (PAGE_CONNECTIONS, "连接", IconName::Activity),
    (PAGE_LOGS, "日志", IconName::ScrollText),
    (PAGE_SETTINGS, "设置", IconName::Settings),
];

/// 主窗口根视图：承载标题栏、左侧导航、速率面板与当前页内容区。
pub(crate) struct MainShellView {
    current_page: usize,
    speed_stats: Entity<SpeedStatsView>,
    home_page: Entity<home::HomePageView>,
    proxy_page: Entity<proxy::ProxyPageView>,
    rules_page: Entity<rules::RulesPageView>,
    config_page: Entity<config_page::ConfigPageView>,
    connections_page: Entity<connections::ConnectionsPageView>,
    logs_page: Entity<logs::LogsPageView>,
    settings_page: Entity<settings::SettingsPageView>,
}

impl MainShellView {
    fn new(
        current_page: usize,
        speed_feed: &SpeedStatsFeed,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let rx = speed_feed.subscribe();
        let speed_stats = cx.new(|cx| SpeedStatsView::new(rx, cx));
        let (
            root,
            start,
            proxy_state,
            rules_state,
            config_state,
            probe_sync_sink,
            settings_state,
            conn_recorder,
            logs_recorder,
        ) = {
            let state = cx.global::<UiAppState>();
            (
                state.root.clone(),
                state.start,
                state.proxy_state.clone(),
                state.rules_state.clone(),
                state.config_state.clone(),
                state.probe_sync_sink.clone(),
                state.settings_state.clone(),
                state.connections_recorder.clone(),
                state.logs_recorder.clone(),
            )
        };
        let home_page = cx.new(|cx| home::HomePageView::new(root, start, cx));
        let proxy_page =
            cx.new(|cx| proxy::ProxyPageView::new(proxy_state, probe_sync_sink.clone(), cx));
        let rules_page = cx.new(|cx| rules::RulesPageView::new(rules_state, window, cx));
        let config_page =
            cx.new(|_| config_page::ConfigPageView::new(config_state, probe_sync_sink));
        let connections_page =
            cx.new(|cx| connections::ConnectionsPageView::new(&conn_recorder, window, cx));
        let logs_page = cx.new(|cx| logs::LogsPageView::new(&logs_recorder, window, cx));
        let settings_page =
            cx.new(|cx| settings::SettingsPageView::new(settings_state, window, cx));
        Self {
            current_page,
            speed_stats,
            home_page,
            proxy_page,
            rules_page,
            config_page,
            connections_page,
            logs_page,
            settings_page,
        }
    }

    fn navigate(&mut self, page: usize, cx: &mut Context<Self>) {
        self.current_page = page;
        cx.global_mut::<UiAppState>().current_page = page;
        match page {
            PAGE_HOME => self.home_page.update(cx, home::HomePageView::refresh_dynamic),
            PAGE_PROXY => self.proxy_page.update(cx, proxy::ProxyPageView::on_enter),
            PAGE_RULES => self.rules_page.update(cx, rules::RulesPageView::on_enter),
            PAGE_CONFIG => self.config_page.update(cx, config_page::ConfigPageView::refresh),
            PAGE_SETTINGS => self.settings_page.update(cx, settings::SettingsPageView::on_enter),
            _ => {}
        }
        cx.notify();
    }

    fn render_sidebar(&self, radii: gpui_kit::Corners<gpui_kit::Pixels>, cx: &mut Context<Self>) -> impl IntoElement {
        let mut menu = SidebarMenu::new().gap_1();
        for &(page, label, icon) in NAV_ITEMS {
            let is_active = self.current_page == page;
            menu = menu.child(
                SidebarMenuItem::new(label)
                    .icon(icon)
                    .active(is_active)
                    // 组件内部在 refine_style 后硬编码 h_7()，用 min_h 确保不被覆盖。
                    .min_h(px(38.0))
                    .px_3()
                    .gap_3()
                    .rounded(px(6.0))
                    .text_sm()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.navigate(page, cx);
                    })),
            );
        }

        let sidebar = Sidebar::new("main-sidebar")
            .flex_1()
            .min_h_0()
            .w_full()
            .collapsible(SidebarCollapsible::None)
            .border_r_0()
            .child(menu);

        v_flex()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .flex_shrink_0()
            .bg(cx.theme().sidebar)
            .rounded_bl(radii.bottom_left)
            .overflow_hidden()
            .child(sidebar)
            .child(
                div()
                    .w_full()
                    .px_2()
                    .flex_shrink_0()
                    .child(div().w_full().h(px(1.0)).bg(cx.theme().window_border)),
            )
            .child(self.speed_stats.clone())
    }

    fn render_content(&self, radii: gpui_kit::Corners<gpui_kit::Pixels>, cx: &App) -> impl IntoElement {
        let content: gpui_kit::AnyElement = match self.current_page {
            PAGE_HOME => self.home_page.clone().into_any_element(),
            PAGE_PROXY => self.proxy_page.clone().into_any_element(),
            PAGE_RULES => self.rules_page.clone().into_any_element(),
            PAGE_CONFIG => self.config_page.clone().into_any_element(),
            PAGE_CONNECTIONS => self.connections_page.clone().into_any_element(),
            PAGE_LOGS => self.logs_page.clone().into_any_element(),
            PAGE_SETTINGS => self.settings_page.clone().into_any_element(),
            _ => {
                let label = NAV_ITEMS
                    .iter()
                    .find(|(page, _, _)| *page == self.current_page)
                    .map_or("主页", |(_, name, _)| *name);
                div()
                    .flex_1()
                    .h_full()
                    .p_6()
                    .text_color(cx.theme().foreground)
                    .child(format!("{label}（页面迁移中）"))
                    .into_any_element()
            }
        };
        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .bg(cx.theme().background)
            .rounded_tl_md()
            .rounded_br(radii.bottom_right)
            .overflow_hidden()
            .child(content)
    }
}

impl Render for MainShellView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let radii = window_corner_radii(window, cx);
        let title_bar = TitleBar::new()
            .bg(cx.theme().title_bar)
            .border_b_0()
            .rounded_tl(radii.top_left)
            .rounded_tr(radii.top_right)
            .on_close_window(|_, window, _| {
                bridge::set_main_window_visible(false);
                window.remove_window();
            })
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                    .text_color(cx.theme().foreground)
                    .child("vague"),
            );

        v_flex()
            .size_full()
            .bg(cx.theme().sidebar)
            .text_color(cx.theme().foreground)
            .rounded_tl(radii.top_left)
            .rounded_tr(radii.top_right)
            .rounded_bl(radii.bottom_left)
            .rounded_br(radii.bottom_right)
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                if !window.default_prevented() {
                    window.blur(cx);
                }
            })
            .child(title_bar)
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.render_sidebar(radii, cx))
                    .child(self.render_content(radii, cx)),
            )
    }
}

// primary_screen_size 已按系统缩放换算为逻辑像素；除以 2.0 为占屏幕宽高各一半（面积 1/4）。
fn resolve_initial_window_size((sw, sh): (f32, f32)) -> (f32, f32) {
    let (width, height) = (sw / 2.0, sh / 2.0);
    if width > MIN_WINDOW_WIDTH && height > MIN_WINDOW_HEIGHT {
        (width, height)
    } else {
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
    }
}

fn initial_window_bounds(cx: &mut App) -> WindowBounds {
    let screen_size = match vague_platform::primary_screen_size() {
        Ok(size) => size,
        Err(error) => {
            crate::log::error(format_args!("读取主显示器尺寸失败：{error}"));
            (1800.0, 1200.0)
        }
    };
    let (width, height) = resolve_initial_window_size(screen_size);
    let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
    WindowBounds::Windowed(bounds)
}

fn build_window_options(cx: &mut App) -> WindowOptions {
    let mut options = TitleBar::window_options();
    options.window_bounds = Some(initial_window_bounds(cx));
    options.window_min_size = Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT)));
    #[cfg(target_os = "linux")]
    {
        options.window_decorations = Some(gpui_kit::WindowDecorations::Client);
        options.window_background = gpui_kit::WindowBackgroundAppearance::Transparent;
    }
    options
}

fn observe_system_appearance(window: &mut Window, _cx: &mut App) {
    window
        .observe_window_appearance(|window, cx| {
            if config::get().settings.app.theme == ThemeMode::System {
                theme::apply_theme(ThemeMode::System, Some(window), cx);
            }
        })
        .detach();
}

/// 打开主窗口或激活已存活的主窗口，并在重建时恢复当前页与外观监听。
pub(crate) fn show_or_open_main_window(cx: &mut App, speed_feed: &SpeedStatsFeed) {
    if let Some(handle) = cx.global::<UiAppState>().main_window {
        let still_alive = handle
            .update(cx, |_, window, _| {
                window.activate_window();
                bridge::set_main_window_visible(true);
                speed_stats::on_window_shown();
            })
            .is_ok();
        if still_alive {
            return;
        }
        cx.global_mut::<UiAppState>().main_window = None;
    }

    let current_page = cx.global::<UiAppState>().current_page;
    let options = build_window_options(cx);
    let feed = speed_feed.clone();
    let task = gpui_kit::open_window(options, cx, move |window, cx| {
        window.on_window_should_close(cx, |_, _| {
            bridge::set_main_window_visible(false);
            true
        });
        theme::apply_theme(config::get().settings.app.theme, Some(window), cx);
        observe_system_appearance(window, cx);
        cx.new(|cx| MainShellView::new(current_page, &feed, window, cx))
    });

    cx.spawn(async move |cx| match task.await {
        Ok((handle, _)) => {
            cx.update(|cx| {
                store_main_window(handle, cx);
                bridge::set_main_window_visible(true);
                speed_stats::on_window_shown();
            });
        }
        Err(error) => {
            crate::log::error(format_args!("打开主窗口失败：{error}"));
        }
    })
    .detach();
}

fn store_main_window(handle: AnyWindowHandle, cx: &mut App) {
    cx.global_mut::<UiAppState>().main_window = Some(handle);
}

fn spawn_command_loop(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<UiCommand>,
    speed_feed: SpeedStatsFeed,
    cx: &App,
) {
    cx.spawn(async move |cx| {
        while let Some(command) = rx.recv().await {
            match command {
                UiCommand::ShowToast { message, kind } => {
                    cx.update(|cx| show_toast_in_main_window(&message, kind, cx));
                }
                UiCommand::ActivateMainWindow => {
                    cx.update(|cx| show_or_open_main_window(cx, &speed_feed));
                }
                UiCommand::Quit => {
                    cx.update(|cx| cx.quit());
                    break;
                }
            }
        }
    })
    .detach();
}

fn show_toast_in_main_window(message: &str, kind: ToastKind, cx: &mut App) {
    if let Some(handle) = cx.global::<UiAppState>().main_window {
        let _ = handle.update(cx, |_, window, cx| {
            bridge::show_toast(window, cx, message, kind);
        });
    }
}

fn start_background_services(root: PathBuf, cx: &mut App) {
    business::start_lifecycle(root.clone());
    let core_root = root.clone();
    crate::runtime::spawn_task(async move {
        if let Err(error) = core::start_core_supervised(core_root).await {
            crate::log::error(format_args!("启动 clash 核心失败: {error}"));
        }
    });

    if let Some(SingleInstanceSlot::Guard(guard)) = cx.global_mut::<UiAppState>().single_instance.take()
    {
        let running = single_instance::start_listener_with(guard, || {
            bridge::emit_activate_main_window();
        });
        cx.global_mut::<UiAppState>().single_instance = Some(SingleInstanceSlot::Running(running));
    }
}

fn cleanup_after_exit(slot: Option<SingleInstanceSlot>) {
    if let Some(SingleInstanceSlot::Running(handle)) = slot {
        crate::runtime::block(handle.shutdown());
    }
    if !tray::exit_cleanup_done() {
        if let Err(error) = business::clear_system_proxy() {
            crate::log::error(format_args!("应用退出时清理系统代理失败：{error}"));
        }
        if let Err(error) = core::stop_core() {
            crate::log::error(format_args!("应用退出时回收核心失败：{error}"));
        }
    }
}

/// 运行 GPUI 桌面应用事件循环；若为重复实例唤醒则返回 `Ok(())`。
pub(crate) fn run(env: Option<BootstrapEnv>) -> Result<(), anyhow::Error> {
    let Some(env) = env else {
        return Ok(());
    };
    let single_instance_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let slot_for_exit = std::sync::Arc::clone(&single_instance_slot);
    let data_root = env.data_root;
    let start = env.start;
    let guard = env.single_instance_guard.map(SingleInstanceSlot::Guard);

    let connections_recorder = connections::start_recorder(
        business::subscribe_tracker_events(),
        crate::event::subscribe_core_state(),
    );
    let logs_recorder =
        logs::start_recorder(stream::logs_rx()?, crate::event::subscribe_core_state());

    gpui_kit::application()
        .with_assets(AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            cx.set_quit_mode(QuitMode::Explicit);
            cx.set_global(UiAppState::new(
                data_root.clone(),
                start,
                guard,
                connections_recorder,
                logs_recorder,
            ));
            theme::apply_theme(config::get().settings.app.theme, None, cx);

            let speed_feed = SpeedStatsFeed::start();
            let command_rx = bridge::init_command_channel();
            spawn_command_loop(command_rx, speed_feed.clone(), cx);
            tray::init(cx);
            start_background_services(data_root, cx);

            if !config::settings().app.silent_start {
                show_or_open_main_window(cx, &speed_feed);
            }

            let slot_holder = std::sync::Arc::clone(&slot_for_exit);
            cx.on_app_quit(move |cx| {
                let slot = cx.global_mut::<UiAppState>().single_instance.take();
                *bridge::lock_unpoisoned(&slot_holder) = slot;
                async {}
            })
            .detach();
        });

    let slot = bridge::lock_unpoisoned(&single_instance_slot).take();
    cleanup_after_exit(slot);
    Ok(())
}

#[cfg(test)]
#[path = "shell_test.rs"]
mod tests;
