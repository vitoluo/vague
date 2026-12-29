// 设置页主视图：3 Tab 容器、输入框同步、应用设置即时保存、统一「应用设置」与 UWP 弹窗触发。

use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Disableable as _, h_flex, v_flex};
use gpui_kit::{
    AppContext as _, Context, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Render, Styled as _, Window, div, px,
};

use super::apply::{AppSettingChange, SettingsDiff, execute_app_setting, execute_apply_plan};
#[cfg(target_os = "windows")]
use super::dialog::enabled_uwp_packages;
use super::dns_view::DnsInputs;
use super::effects::LiveSettingsEffects;
use super::geodata_view::GeoDataInputs;
use super::probe_view::{ProbeInputs, render_probe_tab};
use super::tabs_view::{
    ProxyInputs, SetDnsOutboundPreferIpv4, SetDnsOutboundPreferIpv6, SetThemeDark, SetThemeLight,
    SetThemeSystem, render_app_tab, render_proxy_tab, toggle_setting_flag,
};
use super::{SharedSettingsState, lock_state};
use crate::clash::api;
use crate::config::app_config::{self as config, ThemeMode};
use crate::config::{probe as probe_config, proxy_config};
use crate::ui::bridge::{self, ToastKind};
use crate::ui::pages::probe_sync::build_probe_targets;
use crate::ui::theme;

const TAB_LABELS: &[&str] = &["应用设置", "代理设置", "探测设置"];

pub(crate) struct SettingsPageView {
    state: SharedSettingsState,
    proxy_inputs: ProxyInputs,
    probe_inputs: ProbeInputs,
}

impl SettingsPageView {
    pub(crate) fn new(
        state: SharedSettingsState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let draft = lock_state(&state).text_draft.clone();
        let tun_device = make_input(&draft.tun_device, "vague", window, cx);
        let tun_mtu = make_input(&draft.tun_mtu, "1500", window, cx);
        let tun_fake_ipv4_pool = make_input(
            &draft.tun_fake_ipv4_pool,
            vague_rule::DEFAULT_FAKE_IPV4_POOL,
            window,
            cx,
        );
        let tun_fake_ipv6_pool = make_input(
            &draft.tun_fake_ipv6_pool,
            vague_rule::DEFAULT_FAKE_IPV6_POOL,
            window,
            cx,
        );
        let bind_address = make_input(&draft.bind_address, "127.0.0.1", window, cx);
        let proxy_port = make_input(&draft.proxy_port, "7890", window, cx);
        let dns = DnsInputs::new(&state, &draft, window, cx);
        let geodata = GeoDataInputs::new(&state, &draft, window, cx);
        let connect_timeout = make_input(&draft.probe_connect_timeout_seconds, "3", window, cx);
        let window_seconds = make_input(&draft.probe_window_seconds, "5", window, cx);
        let direct_kb = make_input(&draft.probe_direct_kb_per_second, "50", window, cx);
        let proxy_ratio = make_input(&draft.probe_proxy_speed_ratio, "3.0", window, cx);
        let min_proxy_kb = make_input(&draft.probe_min_proxy_kb_per_second, "50", window, cx);
        let subdomain_threshold =
            make_input(&draft.probe_subdomain_aggregate_threshold, "5", window, cx);
        let auto_skip_ttl_days = make_input(&draft.probe_auto_skip_ttl_days, "7", window, cx);

        wire_text_sync(&state, &tun_device, |t, v| t.tun_device = v, cx);
        wire_text_sync(&state, &tun_mtu, |t, v| t.tun_mtu = v, cx);
        wire_text_sync(&state, &tun_fake_ipv4_pool, |t, v| t.tun_fake_ipv4_pool = v, cx);
        wire_text_sync(&state, &tun_fake_ipv6_pool, |t, v| t.tun_fake_ipv6_pool = v, cx);
        wire_text_sync(&state, &bind_address, |t, v| t.bind_address = v, cx);
        wire_text_sync(&state, &proxy_port, |t, v| t.proxy_port = v, cx);
        wire_text_sync(&state, &connect_timeout, |t, v| t.probe_connect_timeout_seconds = v, cx);
        wire_text_sync(&state, &window_seconds, |t, v| t.probe_window_seconds = v, cx);
        wire_text_sync(&state, &direct_kb, |t, v| t.probe_direct_kb_per_second = v, cx);
        wire_text_sync(&state, &proxy_ratio, |t, v| t.probe_proxy_speed_ratio = v, cx);
        wire_text_sync(&state, &min_proxy_kb, |t, v| t.probe_min_proxy_kb_per_second = v, cx);
        wire_text_sync(&state, &subdomain_threshold, |t, v| t.probe_subdomain_aggregate_threshold = v, cx);
        wire_text_sync(&state, &auto_skip_ttl_days, |t, v| t.probe_auto_skip_ttl_days = v, cx);

        let mut view = Self {
            state,
            proxy_inputs: ProxyInputs {
                tun_device,
                tun_mtu,
                tun_fake_ipv4_pool,
                tun_fake_ipv6_pool,
                bind_address,
                proxy_port,
                dns,
                geodata,
            },
            probe_inputs: ProbeInputs {
                connect_timeout,
                window_seconds,
                direct_kb,
                proxy_ratio,
                min_proxy_kb,
                subdomain_threshold,
                auto_skip_ttl_days,
            },
        };
        view.refresh_probe_targets(cx);
        view
    }

    pub(crate) fn on_enter(&mut self, cx: &mut Context<Self>) {
        self.refresh_probe_targets(cx);
        cx.notify();
    }

    fn refresh_probe_targets(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if !core_state.running || !core_state.is_current() {
            return;
        }
        let revision = core_state.revision();
        let token = {
            let mut view = lock_state(&self.state);
            if view.probe_targets_revision == Some(revision)
                || view.probe_targets_loading_revision == Some(revision)
            {
                return;
            }
            view.probe_targets_loading_revision = Some(revision);
            let t = view.probe_targets_token.wrapping_add(1).max(1);
            view.probe_targets_token = t;
            t
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let _ = tx.send(api::get_proxies().await.ok());
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok(fetched) = rx.await else {
                let is_current = {
                    let mut view = lock_state(&state);
                    if view.probe_targets_token == token {
                        view.probe_targets_loading_revision = None;
                        true
                    } else {
                        false
                    }
                };
                if is_current {
                    crate::log::warning(format_args!("加载探测目标列表任务意外终止，已复位加载状态"));
                }
                return;
            };
            {
                let mut view = lock_state(&state);
                if view.probe_targets_token != token {
                    return;
                }
                view.probe_targets_loading_revision = None;
                if let Some((proxies, probe_group)) = fetched {
                    view.probe_targets = build_probe_targets(&proxies, probe_group.as_deref());
                    view.probe_targets_revision = Some(revision);
                }
            }
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
    }

    fn apply_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let committed = proxy_config::get();
        let committed_probe = probe_config::get();
        let prepared = {
            let mut view = lock_state(&self.state);
            if view.applying_settings || view.operation_busy || !view.settings_dirty {
                return;
            }
            match view.resolve_draft_settings(&committed_probe) {
                Ok((desired, desired_probe)) => {
                    let diff = SettingsDiff::compute(
                        &committed,
                        &desired,
                        &committed_probe,
                        &desired_probe,
                    );
                    if diff.is_empty() {
                        view.load_draft_from(&committed, &committed_probe);
                        Ok(None)
                    } else {
                        view.applying_settings = true;
                        Ok(Some((diff, desired, desired_probe)))
                    }
                }
                Err(err) => Err(err),
            }
        };
        let (diff, desired, desired_probe) = match prepared {
            Err(err) => {
                bridge::show_toast(window, cx, &err, ToastKind::Error);
                return;
            }
            Ok(None) => {
                cx.notify();
                return;
            }
            Ok(Some(task)) => task,
        };
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let report =
                execute_apply_plan(diff, desired, desired_probe, &LiveSettingsEffects).await;
            let _ = tx.send(report);
        });
        let state = Arc::clone(&self.state);
        window
            .spawn(cx, async move |cx| {
                let Ok(report) = rx.await else {
                    lock_state(&state).applying_settings = false;
                    crate::log::warning(format_args!("应用设置后台任务意外终止，已复位忙碌状态"));
                    let _ = cx.update(|window, cx| {
                        bridge::show_toast(
                            window,
                            cx,
                            "应用设置任务意外终止，请重试",
                            ToastKind::Error,
                        );
                        cx.refresh_windows();
                    });
                    return;
                };
                let committed = proxy_config::get();
                let committed_probe = probe_config::get();
                {
                    let mut view = lock_state(&state);
                    view.applying_settings = false;
                    view.sync_committed_segments(&committed, &committed_probe, &report.failed);
                }
                let _ = cx.update(|window, cx| {
                    if report.errors.is_empty() {
                        bridge::show_toast(window, cx, "设置已应用", ToastKind::Success);
                    } else {
                        bridge::show_toast(window, cx, &report.errors.join("；"), ToastKind::Error);
                    }
                    cx.refresh_windows();
                });
            })
            .detach();
    }

    #[cfg(target_os = "windows")]
    fn open_uwp_dialog(state: &SharedSettingsState, window: &mut Window, cx: &mut Context<Self>) {
        let token = {
            let mut view = lock_state(state);
            if view.applying_settings || view.operation_busy {
                return;
            }
            let t = view.uwp_token.wrapping_add(1).max(1);
            view.uwp_token = t;
            t
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(crate::desktop::list_uwp_apps());
        });
        let state = Arc::clone(state);
        window
            .spawn(cx, async move |cx| {
                let Ok(result) = rx.await else {
                    return;
                };
                let apps = {
                    let mut view = lock_state(&state);
                    if view.uwp_token != token {
                        return;
                    }
                    match result {
                        Ok(apps) => {
                            view.uwp_draft = enabled_uwp_packages(&apps);
                            view.uwp_apps = apps.clone();
                            apps
                        }
                        Err(err) => {
                            bridge::emit_toast(format!("加载 UWP 列表失败：{err}"), ToastKind::Error);
                            return;
                        }
                    }
                };
                let _ = cx.update(|window, cx| {
                    super::uwp_dialog::open_uwp_dialog(Arc::clone(&state), apps, window, cx);
                });
            })
            .detach();
    }
}

impl Render for SettingsPageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (active_tab, dirty, validation_error, busy) = {
            let v = lock_state(&self.state);
            (
                v.active_tab,
                v.settings_dirty,
                v.validation_error.clone(),
                v.applying_settings || v.operation_busy,
            )
        };
        let entity_for_tab = cx.entity().clone();
        let tab_bar = TabBar::new("settings-tabs")
            .segmented()
            .selected_index(active_tab)
            .children(
                TAB_LABELS
                    .iter()
                    .map(|label| Tab::new().label(*label).cursor_pointer()),
            )
            .on_click(move |index, _, cx| {
                let index = *index;
                entity_for_tab.update(cx, |this, cx| {
                    lock_state(&this.state).active_tab = index;
                    cx.notify();
                });
            });

        let uwp_state = Arc::clone(&self.state);
        let body: gpui_kit::AnyElement = match active_tab {
            0 => render_app_tab(&self.state, cx).into_any_element(),
            1 => render_proxy_tab(
                &self.state,
                &self.proxy_inputs,
                move |window, cx| {
                    #[cfg(target_os = "windows")]
                    Self::open_uwp_dialog(&uwp_state, window, cx);
                    #[cfg(not(target_os = "windows"))]
                    let _ = (&uwp_state, window, cx);
                },
                cx,
            )
            .into_any_element(),
            _ => render_probe_tab(&self.state, &self.probe_inputs, window, cx).into_any_element(),
        };

        let apply_bar = dirty.then(|| {
            let has_error = validation_error.is_some();
            h_flex()
                .w_full()
                .flex_shrink_0()
                .justify_between()
                .items_center()
                .gap_3()
                .pt_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(cx.theme().danger)
                        .children(validation_error),
                )
                .child(
                    Button::new("settings-apply")
                        .h(px(36.0))
                        .px_4()
                        .primary()
                        .cursor_pointer()
                        .label(if busy { "应用中…" } else { "应用设置" })
                        .disabled(busy || has_error)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.apply_settings(window, cx);
                        })),
                )
        });

        v_flex()
            .size_full()
            .px_4()
            .pt_3()
            .pb_4()
            .gap_2()
            .on_action(cx.listener(|this, _: &SetThemeSystem, window, cx| {
                apply_app_setting(&this.state, AppSettingChange::Theme(ThemeMode::System), window, cx);
            }))
            .on_action(cx.listener(|this, _: &SetThemeLight, window, cx| {
                apply_app_setting(&this.state, AppSettingChange::Theme(ThemeMode::Light), window, cx);
            }))
            .on_action(cx.listener(|this, _: &SetThemeDark, window, cx| {
                apply_app_setting(&this.state, AppSettingChange::Theme(ThemeMode::Dark), window, cx);
            }))
            .on_action(cx.listener(|this, _: &SetDnsOutboundPreferIpv4, _, cx| {
                toggle_setting_flag(&this.state, |cfg| {
                    cfg.dns.outbound_priority = vague_rule::OutboundPriority::PreferIpv4;
                });
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &SetDnsOutboundPreferIpv6, _, cx| {
                toggle_setting_flag(&this.state, |cfg| {
                    cfg.dns.outbound_priority = vague_rule::OutboundPriority::PreferIpv6;
                });
                cx.notify();
            }))
            .child(h_flex().w_full().child(tab_bar))
            .child(v_flex().flex_1().min_h_0().overflow_y_scrollbar().child(body))
            .children(apply_bar)
    }
}

pub(super) fn apply_app_setting(
    state: &SharedSettingsState,
    change: AppSettingChange,
    window: &mut Window,
    cx: &mut gpui_kit::App,
) {
    if change.matches(&config::settings().app) {
        return;
    }
    {
        let mut view = lock_state(state);
        if view.applying_settings || view.operation_busy {
            return;
        }
        view.operation_busy = true;
    }
    window.refresh();
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::runtime::spawn_task(async move {
        let _ = tx.send(execute_app_setting(change, &LiveSettingsEffects).await);
    });
    let state = Arc::clone(state);
    window
        .spawn(cx, async move |cx| {
            let Ok(result) = rx.await else {
                lock_state(&state).operation_busy = false;
                let _ = cx.update(|window, _| window.refresh());
                return;
            };
            let committed = proxy_config::get();
            let committed_probe = probe_config::get();
            {
                let mut view = lock_state(&state);
                view.operation_busy = false;
                view.recompute_dirty(&committed, &committed_probe);
            }
            let _ = cx.update(|window, cx| {
                let (message, kind) = match result {
                    Ok(Some(mode)) => {
                        theme::apply_theme(mode, Some(window), cx);
                        ("设置已保存", ToastKind::Success)
                    }
                    Ok(None) => ("设置已保存", ToastKind::Success),
                    Err(ref err) => (err.as_str(), ToastKind::Error),
                };
                bridge::show_toast(window, cx, message, kind);
                if !matches!(result, Ok(Some(_))) {
                    window.refresh();
                }
            });
        })
        .detach();
}

pub(super) fn make_input(
    value: &str,
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut Context<SettingsPageView>,
) -> Entity<InputState> {
    let val = value.to_string();
    cx.new(|cx| {
        let mut input = InputState::new(window, cx).placeholder(placeholder);
        input.set_value(val, window, cx);
        input
    })
}

pub(super) fn wire_text_sync(
    state: &SharedSettingsState,
    input: &Entity<InputState>,
    assign: impl Fn(&mut super::draft::TextDraft, String) + 'static,
    cx: &mut Context<SettingsPageView>,
) {
    let st = Arc::clone(state);
    cx.subscribe(input, move |_, entity, event: &InputEvent, cx| {
        if matches!(event, InputEvent::Change) {
            let value = entity.read(cx).value().to_string();
            let committed = proxy_config::get();
            let committed_probe = probe_config::get();
            let mut view = lock_state(&st);
            assign(&mut view.text_draft, value);
            view.recompute_dirty(&committed, &committed_probe);
            cx.notify();
        }
    })
    .detach();
}
