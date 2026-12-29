// 通用设置表单行：对齐旧版 form-row.slint（58px 最小高、12px 内边距、可选底部分隔线）。

use gpui_kit::assets::IconName;
use gpui_kit::component::button::Button;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    App, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};

use crate::ui::theme;

pub(crate) fn form_row(
    label: impl Into<String>,
    tooltip: Option<&'static str>,
    control: impl IntoElement,
    cx: &App,
) -> impl IntoElement {
    form_row_with_separator(label, tooltip, true, control, cx)
}

pub(crate) fn form_row_with_separator(
    label: impl Into<String>,
    tooltip: Option<&'static str>,
    has_separator: bool,
    control: impl IntoElement,
    cx: &App,
) -> impl IntoElement {
    let p = theme::palette(cx);
    let label_text: String = label.into();
    let mut left = h_flex()
        .flex_1()
        .min_w_0()
        .items_center()
        .gap_1p5()
        .child(div().text_sm().text_color(p.ink).child(label_text.clone()));
    if let Some(tip) = tooltip {
        left = left.child(
            h_flex()
                .id(SharedString::from(format!("form-row-tip-{label_text}")))
                .flex_shrink_0()
                .items_center()
                .child(Icon::new(IconName::CircleQuestionMark).xsmall().text_color(p.ink_subtle))
                .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx)),
        );
    }

    let mut row = v_flex().w_full().child(
        h_flex()
            .w_full()
            .min_h(px(58.0))
            .p_3()
            .gap_3()
            .items_center()
            .justify_between()
            .child(left)
            .child(control),
    );
    if has_separator {
        row = row.child(div().w_full().h(px(1.0)).bg(p.hairline));
    }
    row
}

/// 摘要 + 编辑图标按钮行：对齐旧版排除网段/跳过代理/跳过探测布局（摘要紧贴左侧标签，编辑按钮靠右）。
#[allow(
    clippy::too_many_arguments,
    reason = "表单摘要编辑行需要显式传入标签、摘要、按钮标识、提示、分隔线、禁用状态与点击回调"
)]
pub(crate) fn summary_edit_row(
    label: impl Into<String>,
    summary: String,
    btn_id: &'static str,
    tooltip: &'static str,
    has_separator: bool,
    disabled: bool,
    cx: &App,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let p = theme::palette(cx);
    let mut row = v_flex().w_full().child(
        h_flex()
            .w_full()
            .min_h(px(58.0))
            .p_3()
            .gap_3()
            .items_center()
            .child(
                div()
                    .flex_shrink_0()
                    .text_sm()
                    .text_color(p.ink)
                    .child(label.into()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .text_color(p.ink_subtle)
                    .truncate()
                    .child(summary),
            )
            .child(
                Button::new(btn_id)
                    .w(px(34.0))
                    .h(px(34.0))
                    .flex_shrink_0()
                    .outline()
                    .cursor_pointer()
                    .icon(Icon::new(IconName::SquarePen).small().text_color(p.ink_subtle))
                    .tooltip(tooltip)
                    .disabled(disabled)
                    .on_click(move |_, window, cx| on_click(window, cx)),
            ),
    );
    if has_separator {
        row = row.child(div().w_full().h(px(1.0)).bg(p.hairline));
    }
    row
}
