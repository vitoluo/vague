// 设置页常规 Tab 视图：应用设置与代理设置（系统代理/TUN 手风琴）表单渲染及下拉菜单动作。

use std::sync::Arc;

#[cfg(target_os = "windows")]
use gpui_kit::assets::IconName;
use gpui_kit::component::accordion::Accordion;
#[cfg(target_os = "windows")]
use gpui_kit::component::button::Button;
use gpui_kit::component::input::{Input, InputState, NumberInput};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, v_flex};
#[cfg(target_os = "windows")]
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::{
    Anchor, Context, Entity, IntoElement, ParentElement as _, StyleRefinement, Styled as _, Window,
    actions, div, px,
};

use super::apply::AppSettingChange;
use super::dns_view::{DnsInputs, render_dns_section};
use super::geodata_view::{GeoDataInputs, render_geodata_section};
use super::validation::{is_valid_bypass_entry, is_valid_ip_cidr};
use super::view::{SettingsPageView, apply_app_setting};
use super::{SharedSettingsState, lock_state};
use crate::config::app_config::{self as config, ThemeMode};
use crate::config::{probe as probe_config, proxy_config};
use crate::ui::components::dropdown_select::dropdown_select_button;
use crate::ui::components::form_row::{form_row, form_row_with_separator, summary_edit_row};
use crate::ui::components::list_editor::{ListEditorOptions, open_list_editor_dialog};
use crate::ui::theme;

actions!(
    settings_page,
    [
        SetThemeSystem,
        SetThemeLight,
        SetThemeDark,
        SetDnsOutboundPreferIpv4,
        SetDnsOutboundPreferIpv6,
    ]
);

pub(super) const CONTROL_WIDTH: f32 = 220.0;

pub(super) struct ProxyInputs {
    pub(super) tun_device: Entity<InputState>,
    pub(super) tun_mtu: Entity<InputState>,
    pub(super) tun_fake_ipv4_pool: Entity<InputState>,
    pub(super) tun_fake_ipv6_pool: Entity<InputState>,
    pub(super) bind_address: Entity<InputState>,
    pub(super) proxy_port: Entity<InputState>,
    pub(super) dns: DnsInputs,
    pub(super) geodata: GeoDataInputs,
}

pub(super) fn toggle_setting_flag(
    state: &SharedSettingsState,
    update: impl FnOnce(&mut proxy_config::ProxyConfig),
) {
    let committed = proxy_config::get();
    let committed_probe = probe_config::get();
    let mut view = lock_state(state);
    update(&mut view.proxy_draft);
    view.recompute_dirty(&committed, &committed_probe);
}

pub(super) fn render_app_tab(
    state: &SharedSettingsState,
    cx: &mut Context<SettingsPageView>,
) -> impl IntoElement {
    let app = config::settings().app;
    let busy = {
        let v = lock_state(state);
        v.applying_settings || v.operation_busy
    };
    let st_auto = Arc::clone(state);
    let st_silent = Arc::clone(state);
    let theme_label = match app.theme {
        ThemeMode::System => "跟随系统",
        ThemeMode::Light => "浅色",
        ThemeMode::Dark => "深色",
    };
    let theme_select = dropdown_select_button("cfg-theme-select", theme_label, busy)
        .w(px(CONTROL_WIDTH))
        .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
            menu.menu_with_check(
                "跟随系统",
                app.theme == ThemeMode::System,
                Box::new(SetThemeSystem),
            )
            .menu_with_check("浅色", app.theme == ThemeMode::Light, Box::new(SetThemeLight))
            .menu_with_check("深色", app.theme == ThemeMode::Dark, Box::new(SetThemeDark))
        });

    v_flex()
        .w_full()
        .child(form_row(
            "开机自启",
            None,
            Switch::new("cfg-auto-start")
                .checked(app.auto_start)
                .disabled(busy)
                .cursor_pointer()
                .on_change(move |checked, window, cx| {
                    apply_app_setting(&st_auto, AppSettingChange::AutoStart(*checked), window, cx);
                }),
            cx,
        ))
        .child(form_row(
            "静默启动",
            None,
            Switch::new("cfg-silent-start")
                .checked(app.silent_start)
                .disabled(busy)
                .cursor_pointer()
                .on_change(move |checked, window, cx| {
                    apply_app_setting(
                        &st_silent,
                        AppSettingChange::SilentStart(*checked),
                        window,
                        cx,
                    );
                }),
            cx,
        ))
        .child(form_row_with_separator("主题", None, false, theme_select, cx))
}

fn render_tun_section(
    state: &SharedSettingsState,
    tun_device: &Entity<InputState>,
    tun_mtu: &Entity<InputState>,
    tun_fake_ipv4_pool: &Entity<InputState>,
    tun_fake_ipv6_pool: &Entity<InputState>,
    cx: &mut Context<SettingsPageView>,
) -> gpui_kit::AnyElement {
    let p = theme::palette(cx);
    let (exclude_items, busy) = {
        let v = lock_state(state);
        (
            v.proxy_draft.tun.exclude_address.clone(),
            v.applying_settings || v.operation_busy,
        )
    };
    let st_exc = Arc::clone(state);
    let summary = if exclude_items.is_empty() {
        "暂无".to_string()
    } else {
        exclude_items.join("、")
    };
    let device_control: gpui_kit::AnyElement = if cfg!(target_os = "macos") {
        div()
            .text_sm()
            .text_color(p.ink_subtle)
            .child("由系统分配 utun 名称")
            .into_any_element()
    } else {
        div()
            .w(px(CONTROL_WIDTH))
            .child(Input::new(tun_device).disabled(busy))
            .into_any_element()
    };
    let exclude_row = summary_edit_row(
        "排除网段",
        summary,
        "tun-exclude-edit",
        "编辑排除网段",
        false,
        busy,
        cx,
        move |window, cx| {
            let st = Arc::clone(&st_exc);
            open_list_editor_dialog(
                ListEditorOptions {
                    title: "排除网段",
                    placeholder: "例如 192.168.0.0/16",
                    initial: exclude_items.clone(),
                    defaults: Some(vague_rule::default_exclude_address()),
                },
                |item| {
                    if is_valid_ip_cidr(item) {
                        Ok(())
                    } else {
                        Err("请输入有效的 IP CIDR".to_string())
                    }
                },
                move |next, _, _| {
                    toggle_setting_flag(&st, |s| s.tun.exclude_address = next);
                },
                window,
                cx,
            );
        },
    );

    v_flex()
        .w_full()
        .child(form_row("网卡名称", None, device_control, cx))
        .child(form_row(
            "MTU",
            None,
            div()
                .w(px(CONTROL_WIDTH))
                .child(NumberInput::new(tun_mtu).stepper(false).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "IPv4 Fake-IP 池",
            Some("CIDR 格式，前缀范围 /8–/20"),
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(tun_fake_ipv4_pool).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "IPv6 Fake-IP 池",
            Some("CIDR 格式，前缀范围 /32–/116"),
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(tun_fake_ipv6_pool).disabled(busy)),
            cx,
        ))
        .child(exclude_row)
        .into_any_element()
}

fn render_system_proxy_section(
    state: &SharedSettingsState,
    bind_address: &Entity<InputState>,
    proxy_port: &Entity<InputState>,
    on_open_uwp: impl Fn(&mut Window, &mut Context<SettingsPageView>) + 'static,
    cx: &mut Context<SettingsPageView>,
) -> gpui_kit::AnyElement {
    let (allow_lan, block_quic, bypass_items, busy) = {
        let v = lock_state(state);
        (
            v.proxy_draft.proxy.allow_lan,
            v.proxy_draft.proxy.block_quic_proxy,
            v.proxy_draft.proxy.bypass_list.clone(),
            v.applying_settings || v.operation_busy,
        )
    };
    let st_lan = Arc::clone(state);
    let st_quic = Arc::clone(state);
    let st_bypass = Arc::clone(state);
    let entity_lan = cx.entity().clone();
    let entity_quic = cx.entity().clone();
    let summary = if bypass_items.is_empty() {
        "暂无".to_string()
    } else {
        bypass_items.join("、")
    };
    let uwp_row = {
        #[cfg(target_os = "windows")]
        {
            let p = theme::palette(cx);
            let on_open_uwp = Arc::new(on_open_uwp);
            Some(form_row(
                "UWP 设置",
                None,
                Button::new("proxy-uwp-edit")
                    .w(px(34.0))
                    .h(px(34.0))
                    .outline()
                    .cursor_pointer()
                    .icon(Icon::new(IconName::SquarePen).small().text_color(p.ink_subtle))
                    .tooltip("UWP 回环代理")
                    .disabled(busy)
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        on_open_uwp(window, cx);
                    })),
                cx,
            ))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = on_open_uwp;
            Option::<gpui_kit::AnyElement>::None
        }
    };

    let bypass_row = summary_edit_row(
        "跳过代理",
        summary,
        "proxy-bypass-edit",
        "编辑跳过代理列表",
        false,
        busy,
        cx,
        move |window, cx| {
            let st = Arc::clone(&st_bypass);
            open_list_editor_dialog(
                ListEditorOptions {
                    title: "跳过代理",
                    placeholder: "输入域名、IP 或通配符",
                    initial: bypass_items.clone(),
                    defaults: Some(vague_rule::default_proxy_bypass_list()),
                },
                |item| {
                    if is_valid_bypass_entry(item, cfg!(target_os = "windows")) {
                        Ok(())
                    } else {
                        Err("请输入有效的绕过地址".to_string())
                    }
                },
                move |next, _, _| {
                    toggle_setting_flag(&st, |s| s.proxy.bypass_list = next);
                },
                window,
                cx,
            );
        },
    );

    let mut rows = v_flex().w_full().child(form_row(
        "允许局域网连接",
        None,
        Switch::new("cfg-allow-lan")
            .checked(allow_lan)
            .disabled(busy)
            .cursor_pointer()
            .on_change(move |_, _, cx| {
                toggle_setting_flag(&st_lan, |s| s.proxy.allow_lan = !s.proxy.allow_lan);
                entity_lan.update(cx, |_, cx| cx.notify());
            }),
        cx,
    ));
    if allow_lan {
        rows = rows.child(form_row(
            "监听地址",
            None,
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(bind_address).disabled(busy)),
            cx,
        ));
    }
    rows.child(form_row(
        "代理端口",
        None,
        div()
            .w(px(CONTROL_WIDTH))
            .child(NumberInput::new(proxy_port).stepper(false).disabled(busy)),
        cx,
    ))
    .child(form_row(
        "拦截 QUIC 代理出站",
        Some("通常运营商会对 UDP 丢包和限速，网速不如 TCP，所以拦截 QUIC 握手以促使回退 TCP"),
        Switch::new("cfg-block-quic")
            .checked(block_quic)
            .disabled(busy)
            .cursor_pointer()
            .on_change(move |_, _, cx| {
                toggle_setting_flag(&st_quic, |s| {
                    s.proxy.block_quic_proxy = !s.proxy.block_quic_proxy;
                });
                entity_quic.update(cx, |_, cx| cx.notify());
            }),
        cx,
    ))
    .children(uwp_row)
    .child(bypass_row)
    .into_any_element()
}

pub(super) fn render_proxy_tab(
    state: &SharedSettingsState,
    inputs: &ProxyInputs,
    on_open_uwp: impl Fn(&mut Window, &mut Context<SettingsPageView>) + 'static,
    cx: &mut Context<SettingsPageView>,
) -> impl IntoElement {
    let (system_open, tun_open, dns_open, geodata_open) = {
        let v = lock_state(state);
        (
            v.proxy_system_section_open,
            v.proxy_tun_section_open,
            v.proxy_dns_section_open,
            v.proxy_geodata_section_open,
        )
    };
    let system_content = render_system_proxy_section(
        state,
        &inputs.bind_address,
        &inputs.proxy_port,
        on_open_uwp,
        cx,
    );
    let tun_content = render_tun_section(
        state,
        &inputs.tun_device,
        &inputs.tun_mtu,
        &inputs.tun_fake_ipv4_pool,
        &inputs.tun_fake_ipv6_pool,
        cx,
    );
    let dns_content = render_dns_section(state, &inputs.dns, cx);
    let geodata_content = render_geodata_section(state, &inputs.geodata, cx);
    let st_toggle = Arc::clone(state);
    let entity_toggle = cx.entity().clone();

    Accordion::new("proxy-settings-accordion")
        .multiple(true)
        .bordered(false)
        .w_full()
        .h_auto()
        .item(|item| {
            item.title("系统代理")
                .title_style(StyleRefinement::default().cursor_pointer())
                .open(system_open)
                .child(system_content)
        })
        .item(|item| {
            item.title("TUN")
                .title_style(StyleRefinement::default().cursor_pointer())
                .open(tun_open)
                .child(tun_content)
        })
        .item(|item| {
            item.title("DNS")
                .title_style(StyleRefinement::default().cursor_pointer())
                .open(dns_open)
                .child(dns_content)
        })
        .item(|item| {
            item.title("GeoData")
                .title_style(StyleRefinement::default().cursor_pointer())
                .open(geodata_open)
                .child(geodata_content)
        })
        .on_toggle_click(move |open_indices, _, cx| {
            let mut v = lock_state(&st_toggle);
            v.proxy_system_section_open = open_indices.contains(&0);
            v.proxy_tun_section_open = open_indices.contains(&1);
            v.proxy_dns_section_open = open_indices.contains(&2);
            v.proxy_geodata_section_open = open_indices.contains(&3);
            drop(v);
            entity_toggle.update(cx, |_, cx| cx.notify());
        })
}
