// 主页卡片渲染：对齐旧版 home.slint 9 张卡片样式、hover、光标与悬停 Tooltip。

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    Anchor, AnyElement, Context, IntoElement, ParentElement as _, Styled as _, actions, div, px,
};

use super::view::HomePageView;
use crate::service as business;
use crate::ui::bridge::{self, ToastKind};
use crate::ui::components::dropdown_select::dropdown_select_button;
use crate::ui::components::overflow_text::overflow_text;
use crate::ui::theme;

actions!(
    home_page,
    [
        SetModeRule,
        SetModeGlobal,
        SetModeDirect,
        CopyEnvPowerShell,
        CopyEnvCmd,
        CopyEnvBash,
    ]
);

fn card_shell(
    id_prefix: &'static str,
    title: &'static str,
    header_right: Option<AnyElement>,
    content: AnyElement,
    detail: Option<String>,
    cx: &Context<HomePageView>,
) -> AnyElement {
    let p = theme::palette(cx);
    let detail_el = detail.map(|text| {
        overflow_text(
            format!("{id_prefix}-detail"),
            text,
            px(12.0),
            p.ink_subtle,
            None,
        )
        .line_height(px(16.0))
    });
    v_flex()
        .w_full()
        .min_h(px(100.0))
        .px_3()
        .py_2p5()
        .gap_1p5()
        .rounded_xl()
        .border_1()
        .border_color(p.edge_subtle)
        .bg(p.surface_1)
        .child(
            h_flex()
                .h(px(24.0))
                .justify_between()
                .items_center()
                .gap_2()
                .child(div().text_xs().text_color(p.ink_subtle).child(title))
                .children(header_right),
        )
        .child(div().w_full().min_w_0().child(content))
        .children(detail_el)
        .into_any_element()
}

fn value_text(id: &'static str, text: String, color: gpui_kit::Hsla) -> AnyElement {
    overflow_text(id, text, px(16.0), color, None).into_any_element()
}

pub(super) fn build_home_cards(
    view: &HomePageView,
    cx: &mut Context<HomePageView>,
) -> Vec<AnyElement> {
    let p = theme::palette(cx);
    let platform_value = value_text("home-platform-value", vague_platform::platform_name(), p.ink);
    let platform_card = card_shell("home-platform", "系统信息", None, platform_value, None, cx);

    let mode_code = view.mode_code().to_string();
    let mode_btn = dropdown_select_button(
        "home-mode-select",
        view.outbound_mode().to_string(),
        !view.core_running(),
    )
    .w_full()
    .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
        menu.menu_with_check("规则模式", mode_code == "rule", Box::new(SetModeRule))
            .menu_with_check("全局模式", mode_code == "global", Box::new(SetModeGlobal))
            .menu_with_check("直连模式", mode_code == "direct", Box::new(SetModeDirect))
    });
    let mode_card = card_shell("home-mode", "出站模式", None, mode_btn.into_any_element(), None, cx);

    let addr_enabled = view.core_running() && view.proxy_address() != "—";
    let addr_btn = dropdown_select_button(
        "home-proxy-addr-select",
        view.proxy_address().to_string(),
        !addr_enabled,
    )
    .w_full()
    .dropdown_menu_with_anchor(Anchor::TopLeft, |menu, _, _| {
        menu.menu("PowerShell", Box::new(CopyEnvPowerShell))
            .menu("CMD", Box::new(CopyEnvCmd))
            .menu("Bash", Box::new(CopyEnvBash))
    });
    let addr_card = card_shell("home-addr", "代理地址", None, addr_btn.into_any_element(), None, cx);

    let sys_switch = Switch::new("home-sys-proxy")
        .checked(view.system_proxy())
        .disabled(!view.core_running())
        .cursor_pointer()
        .on_change(|_, _, _| {
            business::toggle_system_proxy(|error| {
                bridge::emit_toast(format!("系统代理操作失败：{error}"), ToastKind::Error);
            });
        })
        .into_any_element();
    let sys_card = card_shell(
        "home-sys",
        "系统代理",
        Some(sys_switch),
        value_text(
            "home-sys-value",
            if view.system_proxy() {
                "已开启"
            } else {
                "已关闭"
            }
            .to_string(),
            p.ink,
        ),
        None,
        cx,
    );

    let tun_switch = Switch::new("home-tun-proxy")
        .checked(view.tun_proxy())
        .disabled(!view.core_running())
        .cursor_pointer()
        .on_change(|_, _, _| {
            business::toggle_tun(|| {
                bridge::emit_toast(
                    business::TUN_DEVICE_NAME_CONFLICT_MESSAGE,
                    ToastKind::Warning,
                );
            });
        })
        .into_any_element();
    let tun_card = card_shell(
        "home-tun",
        "TUN 代理",
        Some(tun_switch),
        value_text(
            "home-tun-value",
            if view.tun_proxy() {
                "已开启"
            } else {
                "已关闭"
            }
            .to_string(),
            p.ink,
        ),
        None,
        cx,
    );

    let core_actions = h_flex()
        .gap_1()
        .child(
            Button::new("home-restart-core")
                .xsmall()
                .ghost()
                .cursor_pointer()
                .icon(Icon::new(IconName::RotateCw).text_color(p.ink))
                .tooltip("重启核心")
                .on_click(cx.listener(|this, _, _, _| this.restart_core())),
        )
        .child(
            Button::new("home-update-core")
                .xsmall()
                .ghost()
                .cursor_pointer()
                .icon(
                    Icon::new(if view.core_updating() {
                        IconName::LoaderCircle
                    } else {
                        IconName::Download
                    })
                    .text_color(p.ink),
                )
                .tooltip(if view.core_updating() {
                    "更新中"
                } else {
                    "更新核心"
                })
                .disabled(view.core_updating())
                .on_click(cx.listener(|this, _, _, cx| this.update_core(cx))),
        )
        .into_any_element();
    let core_status_color = if view.core_running() {
        p.success
    } else {
        p.danger
    };
    let core_card = card_shell(
        "home-core",
        "核心信息",
        Some(core_actions),
        value_text(
            "home-core-value",
            if view.core_running() {
                "运行中"
            } else {
                "已停止"
            }
            .to_string(),
            core_status_color,
        ),
        Some(view.core_version().to_string()),
        cx,
    );

    let mem_card = card_shell(
        "home-mem",
        "内存使用",
        None,
        value_text(
            "home-mem-value",
            format!("{} + {}", view.client_mem(), view.core_mem()),
            p.ink,
        ),
        Some("客户端 + 核心".to_string()),
        cx,
    );

    let uptime_card = card_shell(
        "home-uptime",
        "运行时间",
        None,
        value_text("home-uptime-value", view.uptime().to_string(), p.ink),
        None,
        cx,
    );

    let update_btn = view.client_update().map(|update| {
        Button::new("home-open-update")
            .xsmall()
            .ghost()
            .cursor_pointer()
            .icon(Icon::new(IconName::CircleAlert).text_color(p.danger))
            .tooltip(format!("发现新版本 {}", update.new_version))
            .on_click(cx.listener(|this, _, _, _| this.open_update_url()))
            .into_any_element()
    });
    let version_text = env!("CARGO_PKG_VERSION").to_string();
    let version_card = card_shell(
        "home-version",
        "版本号",
        update_btn,
        value_text("home-version-value", version_text, p.ink),
        None,
        cx,
    );

    vec![
        platform_card,
        mode_card,
        addr_card,
        sys_card,
        tun_card,
        core_card,
        mem_card,
        uptime_card,
        version_card,
    ]
}
