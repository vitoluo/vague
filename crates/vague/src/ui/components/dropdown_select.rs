// 通用下拉选择触发按钮：基于官方 Button + dropdown_caret(true)，统一视觉与交互样式。

use gpui_kit::component::button::Button;
use gpui_kit::component::Disableable as _;
use gpui_kit::{ElementId, SharedString, Styled as _};

/// 创建统一样式的下拉选择按钮，调用方可按需链式设置宽度并挂载 `.dropdown_menu(...)`。
pub(crate) fn dropdown_select_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    disabled: bool,
) -> Button {
    Button::new(id)
        .outline()
        .dropdown_caret(true)
        .disabled(disabled)
        .cursor_pointer()
        .label(label)
}
