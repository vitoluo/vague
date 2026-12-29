// 通用响应式网格：对齐旧版 responsive-grid.slint，按容器宽度动态计算列数并均分每行宽度。

use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{AnyElement, IntoElement, ParentElement as _, Styled as _, Window, div, px};

use crate::ui::shell::SIDEBAR_WIDTH;

/// 根据可用宽度计算自适应列数，至少 1 列。
pub(crate) fn compute_column_count(available_width: f32, item_min_width: f32, gap: f32) -> usize {
    if available_width <= 0.0 || item_min_width <= 0.0 {
        return 1;
    }
    let raw = ((available_width + gap) / (item_min_width + gap)).floor();
    (raw as usize).max(1)
}

/// 计算主内容区扣除侧栏和水平内边距后的可用宽度（像素）。
pub(crate) fn content_available_width(window: &Window, horizontal_padding: f32) -> f32 {
    let viewport_w: f32 = window.viewport_size().width.into();
    (viewport_w - SIDEBAR_WIDTH - horizontal_padding).max(0.0)
}

/// 将子元素按当前可用宽度排成自适应等宽多列网格，尾行使用占位块保持列宽对齐。
pub(crate) fn responsive_grid(
    items: Vec<AnyElement>,
    available_width: f32,
    item_min_width: f32,
    gap: f32,
) -> impl IntoElement {
    let cols = compute_column_count(available_width, item_min_width, gap);
    let mut rows = v_flex().w_full().gap(px(gap));
    let mut iter = items.into_iter();

    loop {
        let mut row_items = Vec::with_capacity(cols);
        for _ in 0..cols {
            if let Some(el) = iter.next() {
                row_items.push(el);
            } else {
                break;
            }
        }
        if row_items.is_empty() {
            break;
        }
        let missing = cols.saturating_sub(row_items.len());
        let mut row = h_flex().w_full().gap(px(gap));
        for el in row_items {
            row = row.child(div().flex_1().min_w_0().child(el));
        }
        for _ in 0..missing {
            row = row.child(div().flex_1().min_w_0());
        }
        rows = rows.child(row);
    }

    rows
}

#[cfg(test)]
mod tests {
    use super::compute_column_count;

    #[test]
    fn column_count_scales_with_width() {
        // 默认 12px gap, 200px min_width: 3*(200)+2*(12)=624 -> 3 cols
        assert_eq!(compute_column_count(624.0, 200.0, 12.0), 3);
        assert_eq!(compute_column_count(623.0, 200.0, 12.0), 2);
        assert_eq!(compute_column_count(836.0, 200.0, 12.0), 4);
        assert_eq!(compute_column_count(1048.0, 200.0, 12.0), 5);
        assert_eq!(compute_column_count(100.0, 200.0, 12.0), 1);
    }
}
