// 配置页卡片与拖拽重排：卡片渲染、右键/更多菜单动作与拖拽占位幽灵视图。

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    Action, Anchor, AppContext as _, Context, FontWeight, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _, Window,
    div, prelude::FluentBuilder as _, px,
};

use super::snapshot::display_name;
use super::view::ConfigPageView;
use crate::config::app_config::{ConfigEntry, SourceType};
use crate::service::source;
use crate::ui::components::overflow_text::overflow_text;
use crate::ui::theme;

#[derive(Clone, PartialEq, Action)]
#[action(namespace = config_page, no_json)]
pub(super) struct EditConfigInfo {
    pub(super) index: usize,
}

#[derive(Clone, PartialEq, Action)]
#[action(namespace = config_page, no_json)]
pub(super) struct EditConfigContent {
    pub(super) index: usize,
}

#[derive(Clone, PartialEq, Action)]
#[action(namespace = config_page, no_json)]
pub(super) struct UpdateConfig {
    pub(super) index: usize,
}

#[derive(Clone, PartialEq, Action)]
#[action(namespace = config_page, no_json)]
pub(super) struct DeleteConfig {
    pub(super) index: usize,
}

#[derive(Clone, Debug)]
pub(super) struct DraggedConfigCard {
    pub(super) source_index: usize,
    pub(super) path: String,
    pub(super) name: String,
    pub(super) type_label: &'static str,
    pub(super) enabled: bool,
    pub(super) card_width: f32,
}

pub(super) fn clamp_drag_target(
    entries: &[ConfigEntry],
    source_index: usize,
    raw_target: usize,
) -> usize {
    let Some(source) = entries.get(source_index) else {
        return raw_target;
    };
    let enabled_count = entries.iter().filter(|e| e.enabled).count();
    if source.enabled {
        raw_target.min(enabled_count.saturating_sub(1))
    } else {
        let min_disabled = enabled_count.min(entries.len().saturating_sub(1));
        raw_target
            .max(min_disabled)
            .min(entries.len().saturating_sub(1))
    }
}

pub(super) fn preview_entries(entries: &[ConfigEntry], source: usize, target: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    if source < order.len() && target < order.len() && source != target {
        let item = order.remove(source);
        order.insert(target, item);
    }
    order
}

pub(super) struct CardLayoutProps {
    pub(super) orig_idx: usize,
    pub(super) slot_idx: usize,
    pub(super) card_width: f32,
    pub(super) busy: bool,
    pub(super) is_dragging_source: bool,
}

pub(super) fn render_config_card(
    entry: &ConfigEntry,
    props: CardLayoutProps,
    cx: &mut Context<ConfigPageView>,
) -> gpui_kit::AnyElement {
    let CardLayoutProps {
        orig_idx,
        slot_idx,
        card_width,
        busy,
        is_dragging_source,
    } = props;
    let p = theme::palette(cx);
    let border = p.edge_subtle;
    let hover_border = p.edge_hover;
    let card_bg = p.surface_1;
    let fg = p.ink;
    let muted = p.ink_subtle;
    let success = p.success;
    let name = display_name(entry);
    let path = entry.path.clone();
    let toggle_path = path.clone();
    let card_id = SharedString::from(format!("config-card-{path}"));
    let name_id = SharedString::from(format!("cfg-card-name-{path}"));
    let menu_id = SharedString::from(format!("cfg-menu-{path}"));
    let type_label = source::source_type_name(entry.source_type);
    let can_edit_content = matches!(entry.source_type, SourceType::File | SourceType::Content);
    let can_update = entry.source_type != SourceType::Content;
    let drag_payload = DraggedConfigCard {
        source_index: orig_idx,
        path,
        name: name.clone(),
        type_label,
        enabled: entry.enabled,
        card_width,
    };

    h_flex()
        .id(card_id)
        .relative()
        .w_full()
        .h(px(68.0))
        .px_4()
        .gap_3()
        .items_center()
        .rounded_xl()
        .border_1()
        .border_color(if is_dragging_source {
            p.primary
        } else {
            border
        })
        .bg(card_bg)
        .when(is_dragging_source, |el| el.opacity(0.35).border_dashed())
        .when(!is_dragging_source, |el| {
            el.cursor_pointer()
                .hover(move |s| s.border_color(hover_border))
                .active(|s| s.top(px(1.0)))
        })
        .on_drag(drag_payload, |drag, _, _, cx| {
            cx.new(|_| DragGhost {
                name: drag.name.clone(),
                type_label: drag.type_label,
                enabled: drag.enabled,
                card_width: drag.card_width,
            })
        })
        .on_drag_move::<DraggedConfigCard>(cx.listener(
            move |this, event: &gpui_kit::DragMoveEvent<DraggedConfigCard>, _, cx| {
                if !event.bounds.contains(&event.event.position) {
                    return;
                }
                let src = event.drag(cx).source_index;
                let tgt = clamp_drag_target(this.entries(), src, slot_idx);
                this.update_drag_preview(src, tgt, cx);
            },
        ))
        .on_drop(cx.listener(move |this, dragged: &DraggedConfigCard, _, cx| {
            this.finish_drag_drop(dragged.source_index, dragged.path.clone(), slot_idx, cx);
        }))
        .on_click(cx.listener(move |this, _, _, cx| {
            if !busy && !this.is_dragging() {
                this.toggle_enabled(toggle_path.clone(), cx);
            }
        }))
        .child(Icon::new(IconName::GripVertical).small().text_color(muted))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .min_w_0()
                        .child(overflow_text(
                            name_id,
                            name,
                            px(14.0),
                            fg,
                            Some(FontWeight::MEDIUM),
                        ))
                        .child(
                            Tag::secondary()
                                .outline()
                                .xsmall()
                                .rounded_full()
                                .flex_shrink_0()
                                .child(type_label),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(if entry.enabled { success } else { muted })
                        .child(if entry.enabled { "已启用" } else { "已禁用" }),
                ),
        )
        .child(
            Button::new(menu_id)
                .xsmall()
                .ghost()
                .cursor_pointer()
                .icon(IconName::Ellipsis)
                .disabled(busy)
                .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
                    let mut m = menu.menu("编辑信息", Box::new(EditConfigInfo { index: orig_idx }));
                    if can_edit_content {
                        m = m.menu("编辑内容", Box::new(EditConfigContent { index: orig_idx }));
                    }
                    if can_update {
                        m = m.menu("更新", Box::new(UpdateConfig { index: orig_idx }));
                    }
                    m.menu("删除", Box::new(DeleteConfig { index: orig_idx }))
                }),
        )
        .into_any_element()
}

struct DragGhost {
    name: String,
    type_label: &'static str,
    enabled: bool,
    card_width: f32,
}

impl Render for DragGhost {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::palette(cx);
        h_flex()
            .w(px(self.card_width))
            .h(px(68.0))
            .px_4()
            .gap_3()
            .items_center()
            .rounded_xl()
            .border_1()
            .border_color(p.primary)
            .bg(p.surface_1)
            .opacity(0.85)
            .child(Icon::new(IconName::GripVertical).small().text_color(p.ink))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.ink)
                                    .truncate()
                                    .child(self.name.clone()),
                            )
                            .child(
                                Tag::secondary()
                                    .outline()
                                    .xsmall()
                                    .rounded_full()
                                    .flex_shrink_0()
                                    .child(self.type_label),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if self.enabled {
                                p.success
                            } else {
                                p.ink_subtle
                            })
                            .child(if self.enabled { "已启用" } else { "已禁用" }),
                    ),
            )
            .child(Icon::new(IconName::Ellipsis).small().text_color(p.ink_subtle))
    }
}
