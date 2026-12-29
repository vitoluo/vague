// 主页视图：代理开关、出站模式、核心状态与操作、客户端信息与更新提示。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::v_flex;
use gpui_kit::{
    Context, InteractiveElement as _, IntoElement, ParentElement as _, Render, Styled as _, Window,
};

use super::cards;
use super::metrics::{self, VersionUpdate};
use super::{format_uptime, home_static_state, outbound_mode_label};
use crate::clash::{api, core, stream};
use crate::config::proxy_config;
use crate::event::CoreState;
use crate::service as business;
use crate::ui::bridge::{self, AppStatusEvent, ToastKind};
use crate::ui::components::responsive_grid::{content_available_width, responsive_grid};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) struct HomePageView {
    root: PathBuf,
    start: Instant,
    core_running: bool,
    core_version: String,
    outbound_mode: String,
    mode_code: String,
    proxy_address: String,
    system_proxy: bool,
    tun_proxy: bool,
    core_mem: String,
    client_mem: String,
    uptime: String,
    core_updating: bool,
    client_update: Option<VersionUpdate>,
}

impl HomePageView {
    pub(crate) fn new(root: PathBuf, start: Instant, cx: &mut Context<Self>) -> Self {
        let core_state = *crate::event::subscribe_core_state().borrow();
        let mode_code = if core_state.running {
            business::outbound_mode_str().to_string()
        } else {
            String::new()
        };
        let proxy_address = if core_state.running {
            business::proxy_endpoint_from_settings(&proxy_config::get().proxy)
                .map_or_else(|_| "—".to_string(), |endpoint| business::proxy_address(&endpoint))
        } else {
            "—".to_string()
        };
        let mut view = Self {
            root,
            start,
            core_running: core_state.running,
            core_version: "—".to_string(),
            outbound_mode: outbound_mode_label(&mode_code).to_string(),
            mode_code,
            proxy_address,
            system_proxy: business::system_proxy_active(),
            tun_proxy: business::tun_proxy_active(),
            core_mem: "—".to_string(),
            client_mem: "—".to_string(),
            uptime: format_uptime(start.elapsed()),
            core_updating: false,
            client_update: None,
        };
        view.spawn_status_sync(cx);
        view.spawn_dynamic_timer(cx);
        view.spawn_version_check(cx);
        view.refresh_static(core_state, true, cx);
        view.refresh_dynamic(cx);
        view
    }

    fn spawn_status_sync(&mut self, cx: &mut Context<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        bridge::spawn_status_event_listener(move |event| {
            let _ = tx.send(event);
        });
        cx.spawn(async move |this, cx| {
            while let Some(event) = rx.recv().await {
                let ok = this.update(cx, |view, cx| view.apply_status_event(event, cx));
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn spawn_dynamic_timer(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(REFRESH_INTERVAL).await;
                let ok = this.update(cx, |view, cx| {
                    if bridge::is_main_window_visible() {
                        view.refresh_dynamic(cx);
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn spawn_version_check(&mut self, cx: &mut Context<Self>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let _ = tx.send(metrics::check_for_update().await);
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Some(update)) = rx.await {
                let _ = this.update(cx, |view, cx| {
                    view.client_update = Some(update);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn apply_status_event(&mut self, event: AppStatusEvent, cx: &mut Context<Self>) {
        match event {
            AppStatusEvent::OutboundMode(core_state, mode) => {
                if core_state.is_current() {
                    self.outbound_mode = outbound_mode_label(&mode).to_string();
                    self.mode_code = mode;
                    cx.notify();
                }
            }
            AppStatusEvent::SystemProxy(enabled) => {
                self.system_proxy = enabled;
                cx.notify();
            }
            AppStatusEvent::TunProxy(enabled) => {
                self.tun_proxy = enabled;
                cx.notify();
            }
            AppStatusEvent::CoreState(state) => {
                self.refresh_static(state, false, cx);
            }
        }
    }

    pub(crate) fn refresh_dynamic(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if core_state.is_current() {
            self.core_mem = match stream::latest_memory() {
                Ok(Some(snapshot)) => metrics::fmt_mb(snapshot.inuse),
                Ok(None) => "—".to_string(),
                Err(error) => {
                    crate::log::error(format_args!("读取核心内存快照失败：{error}"));
                    "—".to_string()
                }
            };
        }
        self.uptime = format_uptime(self.start.elapsed());
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(business::sample_client_memory_blocking());
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Some(bytes)) = rx.await {
                let _ = this.update(cx, |view, cx| {
                    view.client_mem = metrics::fmt_mb(bytes);
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn refresh_static(&mut self, core_state: CoreState, force: bool, cx: &mut Context<Self>) {
        if !core_state.is_current() {
            return;
        }
        let token = {
            let mut state = bridge::lock_unpoisoned(home_static_state());
            state.begin(core_state, force)
        };
        let Some(token) = token else {
            return;
        };
        if !core_state.running {
            self.apply_static_result(core_state, token, "—", "—", "—", cx);
            return;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let version_result = api::get_version().await;
            let mut success = true;
            let mode_str = business::outbound_mode_str();
            let outbound_mode = outbound_mode_label(mode_str).to_string();
            if core_state.is_current() {
                crate::event::publish_outbound_mode(mode_str, core_state);
            }
            let core_version = match version_result {
                Ok(version) => version.version,
                Err(error) => {
                    success = false;
                    crate::log::error(format_args!("获取核心版本失败：{error}"));
                    "—".to_string()
                }
            };
            let proxy_address = match business::proxy_endpoint_from_settings(&proxy_config::get().proxy)
            {
                Ok(endpoint) => business::proxy_address(&endpoint),
                Err(error) => {
                    success = false;
                    crate::log::error(format_args!("解析首页代理地址失败：{error}"));
                    "—".to_string()
                }
            };
            let current = {
                let mut state = bridge::lock_unpoisoned(home_static_state());
                state.finish(token, core_state, success)
            };
            if current {
                let _ = tx.send((core_version, outbound_mode, proxy_address));
            }
        });
        cx.spawn(async move |this, cx| {
            if let Ok((ver, mode, addr)) = rx.await {
                let _ = this.update(cx, |view, cx| {
                    view.apply_static_result(core_state, token, &ver, &mode, &addr, cx);
                });
            }
        })
        .detach();
    }

    fn apply_static_result(
        &mut self,
        core_state: CoreState,
        token: u64,
        core_version: &str,
        outbound_mode: &str,
        proxy_address: &str,
        cx: &mut Context<Self>,
    ) {
        let matches = {
            let s = bridge::lock_unpoisoned(home_static_state());
            s.request_token == token && s.core_state == core_state && core_state.is_current()
        };
        if !matches {
            return;
        }
        self.core_version = core_version.to_string();
        self.outbound_mode = outbound_mode.to_string();
        self.mode_code = if core_state.running {
            business::outbound_mode_str().to_string()
        } else {
            String::new()
        };
        self.proxy_address = proxy_address.to_string();
        self.core_running = core_state.running;
        self.system_proxy = business::system_proxy_active();
        self.tun_proxy = business::tun_proxy_active();
        cx.notify();
    }

    pub(super) fn restart_core(&self) {
        let root = self.root.clone();
        crate::runtime::spawn_blocking(move || {
            if let Err(error) = core::restart_core(&root) {
                crate::log::error(format_args!("重启 clash 核心失败: {error}"));
                bridge::emit_toast(format!("重启核心失败：{error}"), ToastKind::Error);
            }
        });
    }

    pub(super) fn update_core(&mut self, cx: &mut Context<Self>) {
        if self.core_updating {
            return;
        }
        let request_core_state = *crate::event::subscribe_core_state().borrow();
        self.core_updating = true;
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = api::upgrade().await.map_err(|e| format!("更新核心失败：{e}"));
            let _ = tx.send(result);
        });
        cx.spawn(async move |this, cx| {
            let result = rx.await;
            let _ = this.update(cx, |view, cx| {
                view.core_updating = false;
                if request_core_state.is_current() {
                    match result {
                        Ok(Ok(())) => {
                            bridge::emit_toast("Clash 核心更新成功", ToastKind::Success);
                            let state = *crate::event::subscribe_core_state().borrow();
                            view.refresh_static(state, true, cx);
                        }
                        Ok(Err(error)) => bridge::emit_toast(error, ToastKind::Error),
                        Err(_) => {}
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn open_update_url(&self) {
        let Some(update) = self.client_update.as_ref() else {
            return;
        };
        let url = update.release_url.clone();
        crate::runtime::spawn_blocking(move || {
            if let Err(error) = vague_platform::open_url(&url) {
                crate::log::error(format_args!("打开版本更新页面失败：{error}"));
            }
        });
    }

    pub(super) fn core_running(&self) -> bool {
        self.core_running
    }

    pub(super) fn core_version(&self) -> &str {
        &self.core_version
    }

    pub(super) fn outbound_mode(&self) -> &str {
        &self.outbound_mode
    }

    pub(super) fn mode_code(&self) -> &str {
        &self.mode_code
    }

    pub(super) fn proxy_address(&self) -> &str {
        &self.proxy_address
    }

    pub(super) fn system_proxy(&self) -> bool {
        self.system_proxy
    }

    pub(super) fn tun_proxy(&self) -> bool {
        self.tun_proxy
    }

    pub(super) fn core_mem(&self) -> &str {
        &self.core_mem
    }

    pub(super) fn client_mem(&self) -> &str {
        &self.client_mem
    }

    pub(super) fn uptime(&self) -> &str {
        &self.uptime
    }

    pub(super) fn core_updating(&self) -> bool {
        self.core_updating
    }

    pub(super) fn client_update(&self) -> Option<&VersionUpdate> {
        self.client_update.as_ref()
    }
}

impl Render for HomePageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let avail_w = content_available_width(window, 32.0);
        let cards = cards::build_home_cards(self, cx);
        v_flex()
            .size_full()
            .overflow_y_scrollbar()
            .p_4()
            .on_action(|_: &cards::SetModeRule, _, _| business::set_mode("rule"))
            .on_action(|_: &cards::SetModeGlobal, _, _| business::set_mode("global"))
            .on_action(|_: &cards::SetModeDirect, _, _| business::set_mode("direct"))
            .on_action(|_: &cards::CopyEnvPowerShell, _, _| {
                business::copy_proxy_env(business::Terminal::PowerShell);
            })
            .on_action(|_: &cards::CopyEnvCmd, _, _| {
                business::copy_proxy_env(business::Terminal::Cmd);
            })
            .on_action(|_: &cards::CopyEnvBash, _, _| {
                business::copy_proxy_env(business::Terminal::Bash);
            })
            .child(responsive_grid(cards, avail_w, 200.0, 12.0))
    }
}
