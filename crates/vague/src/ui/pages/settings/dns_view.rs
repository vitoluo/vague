// 设置页「代理设置 -> DNS」手风琴区块渲染与输入框管理。

use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::{Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    Anchor, Context, Entity, IntoElement, ParentElement as _, Styled as _, Window, div, px,
};
use vague_rule::OutboundPriority;

use super::tabs_view::{
    CONTROL_WIDTH, SetDnsOutboundPreferIpv4, SetDnsOutboundPreferIpv6, toggle_setting_flag,
};
use super::validation::dns_server_count_warning;
use super::view::{SettingsPageView, make_input, wire_text_sync};
use super::{SharedSettingsState, lock_state};
use crate::ui::components::dropdown_select::dropdown_select_button;
use crate::ui::components::form_row::{form_row, summary_edit_row};
use crate::ui::components::list_editor::{ListEditorOptions, open_list_editor_dialog};
use crate::ui::theme;

pub(super) struct DnsInputs {
    pub(super) default_dns: Entity<InputState>,
    pub(super) polluted_dns: Entity<InputState>,
    pub(super) clash_ech_dns: Entity<InputState>,
}

impl DnsInputs {
    pub(super) fn new(
        state: &SharedSettingsState,
        draft: &super::draft::TextDraft,
        window: &mut Window,
        cx: &mut Context<SettingsPageView>,
    ) -> Self {
        let default_dns = make_input(&draft.dns_default, "119.29.29.29", window, cx);
        let polluted_dns = make_input(&draft.dns_polluted, "1.1.1.1", window, cx);
        let clash_ech_dns = make_input(&draft.dns_clash_ech, "tls://dot.pub", window, cx);
        wire_text_sync(state, &default_dns, |t, v| t.dns_default = v, cx);
        wire_text_sync(state, &polluted_dns, |t, v| t.dns_polluted = v, cx);
        wire_text_sync(state, &clash_ech_dns, |t, v| t.dns_clash_ech = v, cx);
        Self {
            default_dns,
            polluted_dns,
            clash_ech_dns,
        }
    }
}

fn server_count_hint(text: &'static str, cx: &Context<SettingsPageView>) -> gpui_kit::AnyElement {
    let p = theme::palette(cx);
    // 图标使用语义 warning 色，文字使用高对比度 ink_subtle，确保 Light/Dark 均满足 >= 4.5:1 对比度。
    h_flex()
        .w_full()
        .px_3()
        .pb_2()
        .gap_1p5()
        .items_center()
        .child(Icon::new(IconName::CircleAlert).xsmall().text_color(p.warning))
        .child(div().text_xs().text_color(p.ink_subtle).child(text))
        .into_any_element()
}

fn dns_server_row(
    label: &'static str,
    tooltip: &'static str,
    input: &Entity<InputState>,
    show_hint: bool,
    busy: bool,
    cx: &Context<SettingsPageView>,
) -> gpui_kit::AnyElement {
    let mut block = v_flex().w_full().child(form_row(
        label,
        Some(tooltip),
        div()
            .w(px(CONTROL_WIDTH))
            .child(Input::new(input).disabled(busy)),
        cx,
    ));
    if show_hint {
        block = block.child(server_count_hint(
            "上游超过 2 个可能增加并发查询开销，建议精简至 2 个以内",
            cx,
        ));
    }
    block.into_any_element()
}

fn domain_summary(items: &[String]) -> String {
    if items.is_empty() {
        "暂无".to_owned()
    } else {
        items.join("、")
    }
}

pub(super) fn render_dns_section(
    state: &SharedSettingsState,
    inputs: &DnsInputs,
    cx: &mut Context<SettingsPageView>,
) -> gpui_kit::AnyElement {
    let (direct_items, polluted_items, default_raw, polluted_raw, outbound_priority, busy) = {
        let v = lock_state(state);
        (
            v.proxy_draft.dns.direct_domains.clone(),
            v.proxy_draft.dns.polluted_domains.clone(),
            v.text_draft.dns_default.clone(),
            v.text_draft.dns_polluted.clone(),
            v.proxy_draft.dns.outbound_priority,
            v.applying_settings || v.operation_busy,
        )
    };
    let priority_label = match outbound_priority {
        OutboundPriority::PreferIpv4 => "优先 IPv4",
        OutboundPriority::PreferIpv6 => "优先 IPv6",
    };
    let priority_select = dropdown_select_button("cfg-dns-outbound-priority", priority_label, busy)
        .w(px(CONTROL_WIDTH))
        .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
            menu.menu_with_check(
                "优先 IPv4",
                outbound_priority == OutboundPriority::PreferIpv4,
                Box::new(SetDnsOutboundPreferIpv4),
            )
            .menu_with_check(
                "优先 IPv6",
                outbound_priority == OutboundPriority::PreferIpv6,
                Box::new(SetDnsOutboundPreferIpv6),
            )
        });
    let st_direct = Arc::clone(state);
    let st_polluted = Arc::clone(state);

    let direct_row = summary_edit_row(
        "直连域名列表",
        domain_summary(&direct_items),
        "dns-direct-domains-edit",
        "编辑直连域名列表",
        true,
        busy,
        cx,
        move |window, cx| {
            let st = Arc::clone(&st_direct);
            open_list_editor_dialog(
                ListEditorOptions {
                    title: "直连域名列表",
                    placeholder: "例如 GEOSITE,cn 或 DOMAIN-SUFFIX,example.com",
                    initial: direct_items.clone(),
                    defaults: Some(vague_rule::default_direct_domains()),
                },
                |item| vague_rule::proxy_config::parse_dns_domain_rule(item).map(|_| ()),
                move |next, _, _| {
                    let normalized = vague_rule::proxy_config::normalize_dns_domain_list(&next);
                    toggle_setting_flag(&st, |cfg| cfg.dns.direct_domains = normalized);
                },
                window,
                cx,
            );
        },
    );

    let polluted_row = summary_edit_row(
        "污染域名列表",
        domain_summary(&polluted_items),
        "dns-polluted-domains-edit",
        "编辑污染域名列表",
        false,
        busy,
        cx,
        move |window, cx| {
            let st = Arc::clone(&st_polluted);
            open_list_editor_dialog(
                ListEditorOptions {
                    title: "污染域名列表",
                    placeholder: "例如 GEOSITE,google 或 DOMAIN-SUFFIX,example.com",
                    initial: polluted_items.clone(),
                    defaults: None,
                },
                |item| vague_rule::proxy_config::parse_dns_domain_rule(item).map(|_| ()),
                move |next, _, _| {
                    let normalized = vague_rule::proxy_config::normalize_dns_domain_list(&next);
                    toggle_setting_flag(&st, |cfg| cfg.dns.polluted_domains = normalized);
                },
                window,
                cx,
            );
        },
    );

    v_flex()
        .w_full()
        .child(dns_server_row(
            "默认 DNS",
            "英文逗号分隔",
            &inputs.default_dns,
            dns_server_count_warning(&default_raw),
            busy,
            cx,
        ))
        .child(dns_server_row(
            "防污染 DNS",
            "必须支持 EDNS0",
            &inputs.polluted_dns,
            dns_server_count_warning(&polluted_raw),
            busy,
            cx,
        ))
        .child(form_row(
            "clash ech 查询",
            Some("仅支持 https://、tls:// 或 quic:// 前缀"),
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(&inputs.clash_ech_dns).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "出站优先级",
            Some("仅影响本程序 DNS 解析与直连出站的双栈选择（有 IPv6 出站时生效）"),
            priority_select,
            cx,
        ))
        .child(direct_row)
        .child(polluted_row)
        .into_any_element()
}
