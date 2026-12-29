// 设置页「探测设置」Tab 视图：使用官方 Switch、DropdownMenu(Action)、NumberInput 与 Accordion。

use std::sync::Arc;

use gpui_kit::component::accordion::Accordion;
use gpui_kit::component::input::{InputState, NumberInput};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, v_flex};
use gpui_kit::{
    Action, Anchor, Context, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Styled as _, Window, div, px,
};

use super::{SettingsViewState, SharedSettingsState, lock_state};
use crate::config::{probe as probe_config, proxy_config};
use crate::ui::bridge::{self, ToastKind};
use crate::ui::components::dropdown_select::dropdown_select_button;
use crate::ui::components::form_row::{form_row, form_row_with_separator, summary_edit_row};
use crate::ui::components::list_editor::{ListEditorOptions, open_list_editor_dialog};

const CONTROL_WIDTH: f32 = 220.0;

#[derive(Clone, PartialEq, Action)]
#[action(namespace = settings_probe, no_json)]
pub(super) struct SelectProbeProxy {
    pub(super) name: String,
}

pub(super) struct ProbeInputs {
    pub(super) connect_timeout: Entity<InputState>,
    pub(super) window_seconds: Entity<InputState>,
    pub(super) direct_kb: Entity<InputState>,
    pub(super) proxy_ratio: Entity<InputState>,
    pub(super) min_proxy_kb: Entity<InputState>,
    pub(super) subdomain_threshold: Entity<InputState>,
    pub(super) auto_skip_ttl_days: Entity<InputState>,
}

pub(super) fn render_probe_tab(
    state: &SharedSettingsState,
    inputs: &ProbeInputs,
    _window: &mut Window,
    cx: &mut Context<super::SettingsPageView>,
) -> impl IntoElement {
    let (probe, targets, advanced_open, busy) = {
        let view = lock_state(state);
        (
            view.probe_draft.clone(),
            view.probe_targets.clone(),
            view.advanced_probe_open,
            view.applying_settings || view.operation_busy,
        )
    };

    let selected_label = probe
        .probe_proxy
        .as_deref()
        .and_then(|name| targets.iter().find(|t| t.name == name))
        .map(|t| t.label.clone())
        .or_else(|| probe.probe_proxy.clone())
        .unwrap_or_else(|| "请选择节点或策略组".to_string());
    let current_proxy = probe.probe_proxy.clone();
    let proxy_select = dropdown_select_button(
        "probe-proxy-select",
        selected_label,
        busy || targets.is_empty(),
    )
    .w(px(CONTROL_WIDTH))
    .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
        let mut m = menu;
        for target in &targets {
            let checked = current_proxy.as_deref() == Some(target.name.as_str());
            m = m.menu_with_check(
                target.label.clone(),
                checked,
                Box::new(SelectProbeProxy {
                    name: target.name.clone(),
                }),
            );
        }
        m
    });

    let state_toggle = Arc::clone(state);
    let state_low_speed = Arc::clone(state);
    let state_skip = Arc::clone(state);
    let state_adv = Arc::clone(state);
    let state_persist_ip = Arc::clone(state);
    let state_action = Arc::clone(state);
    let skip_list_summary = if probe.skip_list.is_empty() {
        "暂无".to_string()
    } else {
        probe.skip_list.join("、")
    };
    let skip_items = probe.skip_list.clone();

    let entity_toggle = cx.entity().clone();
    let entity_low_speed = cx.entity().clone();
    let entity_adv = cx.entity().clone();
    let entity_persist = cx.entity().clone();
    let entity_action = cx.entity().clone();

    let advanced_content = v_flex()
        .w_full()
        .pt_1()
        .child(form_row(
            "持久化 IP 类规则",
            Some("因为 IP 池归属常变更导致规则陈旧，持久化意义不大，所以默认关闭"),
            Switch::new("probe-persist-ip")
                .checked(probe.persist_ip_rules)
                .disabled(busy)
                .cursor_pointer()
                .on_change(move |_, _, cx| {
                    update_probe_flag(&state_persist_ip, |p| {
                        p.persist_ip_rules = !p.persist_ip_rules;
                    });
                    entity_persist.update(cx, |_, cx| cx.notify());
                }),
            cx,
        ))
        .child(form_row(
            "子域名聚合阈值",
            Some("多条父域名相同的子域名DOMAIN规则合并为一条父域名DOMAIN-SUFFIX规则"),
            div()
                .w(px(CONTROL_WIDTH))
                .child(NumberInput::new(&inputs.subdomain_threshold).stepper(false).disabled(busy)),
            cx,
        ))
        .child(form_row_with_separator(
            "自动跳过记录 TTL",
            Some("单位（天），同一目标 5 次探测失败后此时间内不会再次探测"),
            false,
            div()
                .w(px(CONTROL_WIDTH))
                .child(NumberInput::new(&inputs.auto_skip_ttl_days).stepper(false).disabled(busy)),
            cx,
        ));

    let advanced_section = div().pt_3().child(
        Accordion::new("probe-advanced-accordion")
            .bordered(false)
            .item(|item| {
                item.title(div().w_full().cursor_pointer().child("高级设置"))
                    .open(advanced_open)
                    .child(advanced_content)
            })
            .on_toggle_click(move |open_indices, _, cx| {
                lock_state(&state_adv).advanced_probe_open = open_indices.contains(&0);
                entity_adv.update(cx, |_, cx| cx.notify());
            }),
    );

    let mut rows = v_flex()
        .w_full()
        .on_action(move |action: &SelectProbeProxy, _, cx| {
            let committed = proxy_config::get();
            let committed_probe = probe_config::get();
            {
                let mut view = lock_state(&state_action);
                view.probe_draft.probe_proxy = Some(action.name.clone());
                view.recompute_dirty(&committed, &committed_probe);
            }
            entity_action.update(cx, |_, cx| cx.notify());
        })
        .child(form_row(
            "自动代理探测",
            Some("对连接超时或网速不达标的直连连接进行改走代理出站的探测，成功后持久化代理规则"),
            Switch::new("probe-enabled")
                .checked(probe.enabled)
                .disabled(busy)
                .cursor_pointer()
                .on_change(move |_, _, cx| {
                    let current_rev = crate::event::subscribe_core_state().borrow().revision();
                    let committed = proxy_config::get();
                    let committed_probe = probe_config::get();
                    {
                        let mut view = lock_state(&state_toggle);
                        let next = !view.probe_draft.enabled;
                        if next && !has_valid_target(&view, current_rev) {
                            view.probe_draft.enabled = false;
                            bridge::emit_toast("请先选择可用的探测代理", ToastKind::Error);
                        } else {
                            view.probe_draft.enabled = next;
                            view.recompute_dirty(&committed, &committed_probe);
                        }
                    }
                    entity_toggle.update(cx, |_, cx| cx.notify());
                }),
            cx,
        ))
        .child(form_row("探测代理", None, proxy_select, cx))
        .child(form_row(
            "连接超时",
            Some("单位（秒）"),
            div()
                .w(px(CONTROL_WIDTH))
                .child(NumberInput::new(&inputs.connect_timeout).stepper(false).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "低速探测",
            None,
            Switch::new("probe-low-speed")
                .checked(probe.low_speed.enabled)
                .disabled(busy)
                .cursor_pointer()
                .on_change(move |_, _, cx| {
                    update_probe_flag(&state_low_speed, |p| {
                        p.low_speed.enabled = !p.low_speed.enabled;
                    });
                    entity_low_speed.update(cx, |_, cx| cx.notify());
                }),
            cx,
        ));

    if probe.low_speed.enabled {
        rows = rows
            .child(form_row(
                "探测时长",
                Some("单位（秒）"),
                div()
                    .w(px(CONTROL_WIDTH))
                    .child(NumberInput::new(&inputs.window_seconds).stepper(false).disabled(busy)),
                cx,
            ))
            .child(form_row(
                "直连网速阈值",
                Some("单位（KB/s）"),
                div()
                    .w(px(CONTROL_WIDTH))
                    .child(NumberInput::new(&inputs.direct_kb).stepper(false).disabled(busy)),
                cx,
            ))
            .child(form_row(
                "代理加速倍数",
                None,
                div()
                    .w(px(CONTROL_WIDTH))
                    .child(NumberInput::new(&inputs.proxy_ratio).stepper(false).disabled(busy)),
                cx,
            ))
            .child(form_row(
                "代理保底速率",
                Some("单位（KB/s）"),
                div()
                    .w(px(CONTROL_WIDTH))
                    .child(NumberInput::new(&inputs.min_proxy_kb).stepper(false).disabled(busy)),
                cx,
            ));
    }

    let skip_row = summary_edit_row(
        "跳过探测",
        skip_list_summary,
        "probe-skip-edit",
        "编辑跳过探测列表",
        false,
        busy,
        cx,
        move |window, cx| {
            let state_save = Arc::clone(&state_skip);
            open_list_editor_dialog(
                ListEditorOptions {
                    title: "跳过探测列表",
                    placeholder: "例如 DOMAIN,www.example.com 或 IP-CIDR,127.0.0.0/8",
                    initial: skip_items.clone(),
                    defaults: Some(probe_config::default_skip_list()),
                },
                |item| vague_rule::probe::parse_skip_rule(item).map(|_| ()),
                move |next, _, _| {
                    let committed = proxy_config::get();
                    let committed_probe = probe_config::get();
                    let mut view = lock_state(&state_save);
                    view.probe_draft.skip_list = probe_config::normalize_skip_list(&next);
                    view.recompute_dirty(&committed, &committed_probe);
                },
                window,
                cx,
            );
        },
    );

    rows.child(skip_row).child(advanced_section)
}

fn update_probe_flag(
    state: &SharedSettingsState,
    update: impl FnOnce(&mut probe_config::ProbeConfig),
) {
    let committed = proxy_config::get();
    let committed_probe = probe_config::get();
    let mut view = lock_state(state);
    update(&mut view.probe_draft);
    view.recompute_dirty(&committed, &committed_probe);
}

fn has_valid_target(view: &SettingsViewState, current_rev: crate::event::CoreRevision) -> bool {
    view.probe_draft.probe_proxy.as_deref().is_some_and(|name| {
        view.probe_targets_revision == Some(current_rev)
            && view.probe_targets.iter().any(|t| t.name == name)
    })
}
