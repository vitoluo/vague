// 单行截断文本 + 溢出悬停 Tooltip：仅当 preferred_width > width 时挂载 Tooltip。

use std::cell::RefCell;
use std::collections::HashMap;

use gpui_kit::base::ElementExt as _;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::{
    ElementId, Font, FontWeight, Hsla, InteractiveElement as _, ParentElement as _, Pixels,
    SharedString, StatefulInteractiveElement as _, Styled as _, TextRun, Window, div, px,
};

thread_local! {
    /// 记录各文本元素在最近一次 prepaint 中是否实际溢出。
    static OVERFLOW_MAP: RefCell<HashMap<ElementId, bool>> = RefCell::new(HashMap::new());
}

fn measure_single_line_width(
    window: &Window,
    text: &SharedString,
    font_size: Pixels,
    color: Hsla,
    font_weight: Option<FontWeight>,
) -> Pixels {
    if text.is_empty() {
        return px(0.0);
    }
    let mut font: Font = window.text_style().font();
    if let Some(weight) = font_weight {
        font.weight = weight;
    }
    let run = TextRun {
        len: text.len(),
        font,
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    window
        .text_system()
        .shape_line(text.clone(), font_size, &[run], None)
        .width
}

/// 渲染单行截断文本，仅在文本真实宽度超出容器宽度时悬停弹出完整内容 Tooltip。
pub(crate) fn overflow_text(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    font_size: Pixels,
    color: Hsla,
    font_weight: Option<FontWeight>,
) -> gpui_kit::Stateful<gpui_kit::Div> {
    let id = id.into();
    let text = text.into();
    let tip = text.clone();
    let state_id = id.clone();

    let is_overflow = OVERFLOW_MAP.with(|map| map.borrow().get(&state_id).copied().unwrap_or(false));

    let mut el = div()
        .id(id)
        .min_w_0()
        .text_size(font_size)
        .text_color(color)
        .truncate()
        .on_prepaint(move |bounds, window, _| {
            let preferred_width =
                measure_single_line_width(window, &tip, font_size, color, font_weight);
            let next_overflow = preferred_width > bounds.size.width + px(0.5);
            let changed = OVERFLOW_MAP.with(|map| {
                let mut map = map.borrow_mut();
                let prev = map.insert(state_id.clone(), next_overflow);
                prev.unwrap_or(false) != next_overflow
            });
            if changed {
                window.on_next_frame(|_, cx| cx.refresh_windows());
            }
        })
        .child(text.clone());

    if let Some(weight) = font_weight {
        el = el.font_weight(weight);
    }
    if is_overflow {
        el = el.tooltip(move |window, cx| Tooltip::new(text.clone()).build(window, cx));
    }
    el
}
