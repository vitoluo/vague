// 字符串列表编辑器弹窗：对齐旧版 settings.slint 列表编辑弹框。

use std::sync::{Arc, Mutex};

use gpui_kit::assets::IconName;
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{
    App, AppContext as _, Entity, IntoElement, ParentElement as _, Render, Styled as _, Window,
    div, px,
};

use crate::ui::bridge;
use crate::ui::theme;

type ListValidator = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

struct ListEditorState {
    items: Arc<Mutex<Vec<String>>>,
    input: Entity<InputState>,
    error: Option<String>,
    validator: ListValidator,
}

impl Render for ListEditorState {
    fn render(&mut self, _window: &mut Window, cx: &mut gpui_kit::Context<Self>) -> impl IntoElement {
        let items = bridge::lock_unpoisoned(&self.items).clone();
        let p = theme::palette(cx);

        let mut list = v_flex().gap_2().max_h(px(300.0)).overflow_y_scrollbar();
        for (idx, item) in items.into_iter().enumerate() {
            let remove_items = Arc::clone(&self.items);
            list = list.child(
                h_flex()
                    .w_full()
                    .h(px(34.0))
                    .px_3()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .rounded_md()
                    .bg(p.surface_2)
                    .border_1()
                    .border_color(p.edge_subtle)
                    .child(div().flex_1().min_w_0().truncate().text_sm().text_color(p.ink).child(item))
                    .child(
                        Button::new(("list-del", idx))
                            .w(px(28.0))
                            .h(px(28.0))
                            .ghost()
                            .cursor_pointer()
                            .icon(IconName::X)
                            .tooltip("删除")
                            .on_click(cx.listener(move |_, _, _, cx| {
                                let mut guard = bridge::lock_unpoisoned(&remove_items);
                                if idx < guard.len() {
                                    guard.remove(idx);
                                }
                                cx.notify();
                            })),
                    ),
            );
        }

        let err_el = self
            .error
            .as_ref()
            .map(|msg| div().text_xs().text_color(p.danger).child(msg.clone()));

        v_flex()
            .w_full()
            .gap_3()
            .child(list)
            .children(err_el)
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.input)))
                    .child(
                        Button::new("list-add")
                            .w(px(34.0))
                            .h(px(34.0))
                            .ghost()
                            .cursor_pointer()
                            .icon(IconName::Plus)
                            .tooltip("添加")
                            .on_click(cx.listener(|this, _, window, cx| {
                                let raw = this.input.read(cx).value().trim().to_string();
                                if raw.is_empty() {
                                    return;
                                }
                                if let Err(err) = (this.validator)(&raw) {
                                    this.error = Some(err);
                                    cx.notify();
                                    return;
                                }
                                {
                                    let mut guard = bridge::lock_unpoisoned(&this.items);
                                    if !guard.iter().any(|item| item == &raw) {
                                        guard.push(raw);
                                    }
                                }
                                this.error = None;
                                this.input.update(cx, |input, cx| input.set_value("", window, cx));
                                cx.notify();
                            })),
                    ),
            )
    }
}

/// 打开列表编辑弹窗的配置项。
pub(crate) struct ListEditorOptions {
    pub(crate) title: &'static str,
    pub(crate) placeholder: &'static str,
    pub(crate) initial: Vec<String>,
    /// 传入时在底部显示「恢复默认」按钮（仅重置当前弹框草稿）。
    pub(crate) defaults: Option<Vec<String>>,
}

/// 打开通用列表编辑弹窗。
pub(crate) fn open_list_editor_dialog(
    options: ListEditorOptions,
    validator: impl Fn(&str) -> Result<(), String> + Send + Sync + 'static,
    on_save: impl Fn(Vec<String>, &mut Window, &mut App) + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    let ListEditorOptions {
        title,
        placeholder,
        initial,
        defaults,
    } = options;
    let items = Arc::new(Mutex::new(initial));
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    let body = cx.new(|_| ListEditorState {
        items: Arc::clone(&items),
        input,
        error: None,
        validator: Arc::new(validator),
    });
    let on_save = std::rc::Rc::new(on_save);
    window.open_dialog(cx, move |dialog, _, _| {
        let items = Arc::clone(&items);
        let save = std::rc::Rc::clone(&on_save);
        let body = body.clone();
        let reset_btn = defaults.clone().map(|default_items| {
            let body = body.clone();
            Button::new("list-editor-reset")
                .ghost()
                .cursor_pointer()
                .label("恢复默认")
                .on_click(move |_, window, cx| {
                    let values = default_items.clone();
                    body.update(cx, |this, cx| {
                        *bridge::lock_unpoisoned(&this.items) = values;
                        this.error = None;
                        this.input
                            .update(cx, |input, cx| input.set_value("", window, cx));
                        cx.notify();
                    });
                })
        });
        dialog
            .w(px(520.0))
            .title(title)
            .child(body)
            .footer(
                DialogFooter::new()
                    .children(reset_btn)
                    .child(
                        Button::new("list-editor-cancel")
                            .ghost()
                            .cursor_pointer()
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("list-editor-save")
                            .primary()
                            .cursor_pointer()
                            .label("保存")
                            .on_click(move |_, window, cx| {
                                let next = bridge::lock_unpoisoned(&items).clone();
                                save(next, window, cx);
                                window.close_dialog(cx);
                            }),
                    ),
            )
    });
}
