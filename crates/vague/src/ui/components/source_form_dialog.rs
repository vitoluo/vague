// 配置源添加/编辑弹窗：支持 HTTP / 文件 / 内容三种类型，内容类型使用官方 Editor。

use std::rc::Rc;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::{Editor, EditorState, Input, InputState};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::{
    Anchor, App, AppContext as _, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, Styled as _, Window, actions, div, px,
};

use crate::service::source;
use crate::ui::components::dropdown_select::dropdown_select_button;

actions!(
    source_form_dialog,
    [SelectHttpType, SelectFileType, SelectContentType]
);

const ARRAY_MERGE_HINT: &str = "YAML 对象配置；数组默认整体覆盖。合并规则：key::^ 前置插入，key::$ 末尾追加，key::<索引> 插入到指定索引之后（如 rules::0）";

/// 打开配置弹窗的初始表单字段。
#[derive(Clone, Debug, Default)]
pub(crate) struct SourceFormInitial {
    pub(crate) editing_path: String,
    pub(crate) name: String,
    pub(crate) source_type: String,
    pub(crate) source_uri: String,
    pub(crate) content: String,
}

/// 弹窗提交载荷。
#[derive(Clone, Debug)]
pub(crate) struct SourceFormPayload {
    pub(crate) editing_path: String,
    pub(crate) name: String,
    pub(crate) source_type: String,
    pub(crate) source_uri: String,
    pub(crate) content: String,
}

struct SourceFormBody {
    name_input: Entity<InputState>,
    uri_input: Entity<InputState>,
    content_editor: Entity<EditorState>,
    source_type: String,
}

impl SourceFormBody {
    fn type_label(&self) -> &'static str {
        match self.source_type.as_str() {
            "file" => "文件",
            "content" => "内容",
            _ => "HTTP",
        }
    }
}

impl Render for SourceFormBody {
    fn render(
        &mut self,
        _window: &mut Window,
        cx: &mut gpui_kit::Context<Self>,
    ) -> impl IntoElement {
        let is_file = self.source_type == "file";
        let is_content = self.source_type == "content";
        let muted = cx.theme().muted_foreground;
        let current_type = self.source_type.clone();

        let type_trigger = dropdown_select_button("source-type-select", self.type_label(), false)
            .w_full()
            .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
                menu.menu_with_check("HTTP", current_type == "http", Box::new(SelectHttpType))
                    .menu_with_check("文件", current_type == "file", Box::new(SelectFileType))
                    .menu_with_check(
                        "内容",
                        current_type == "content",
                        Box::new(SelectContentType),
                    )
            });

        let source_section = if is_content {
            v_flex()
                .w_full()
                .gap_1p5()
                .child(div().text_xs().text_color(muted).child("配置内容"))
                .child(div().text_xs().text_color(muted).child(ARRAY_MERGE_HINT))
                .child(Editor::new(&self.content_editor).h(px(260.0)))
        } else {
            let mut uri_row = h_flex()
                .w_full()
                .gap_2()
                .items_center()
                .child(div().flex_1().min_w_0().child(Input::new(&self.uri_input)));
            if is_file {
                uri_row = uri_row.child(
                    Button::new("source-pick-file")
                        .cursor_pointer()
                        .label("选择")
                        .on_click(cx.listener(|this, _, window, cx| {
                            let (tx, rx) = tokio::sync::oneshot::channel();
                            crate::runtime::spawn_blocking(move || {
                                let _ = tx.send(source::pick_yaml_file());
                            });
                            let uri_input = this.uri_input.clone();
                            window
                                .spawn(cx, async move |cx| match rx.await {
                                    Ok(Ok(Some(path))) => {
                                        let text = path.display().to_string();
                                        let _ = cx.update(|window, cx| {
                                            uri_input.update(cx, |input, cx| {
                                                input.set_value(text, window, cx);
                                            });
                                        });
                                    }
                                    Ok(Err(error)) => {
                                        crate::ui::bridge::emit_toast(
                                            format!("选择文件失败：{error}"),
                                            crate::ui::bridge::ToastKind::Error,
                                        );
                                    }
                                    Ok(Ok(None)) | Err(_) => {}
                                })
                                .detach();
                        })),
                );
            }
            v_flex()
                .w_full()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child(if is_file { "配置文件" } else { "下载地址" }),
                )
                .child(uri_row)
        };

        v_flex()
            .w_full()
            .gap_2()
            .on_action(cx.listener(|this, _: &SelectHttpType, _, cx| {
                this.source_type = "http".to_string();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &SelectFileType, _, cx| {
                this.source_type = "file".to_string();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &SelectContentType, _, cx| {
                this.source_type = "content".to_string();
                cx.notify();
            }))
            .child(div().text_xs().text_color(muted).child("配置名称"))
            .child(Input::new(&self.name_input))
            .child(div().text_xs().text_color(muted).child("类型"))
            .child(type_trigger)
            .child(source_section)
    }
}

/// 打开配置源添加/编辑弹窗。
pub(crate) fn open_source_form_dialog(
    initial: SourceFormInitial,
    on_submit: impl Fn(SourceFormPayload, &mut App) + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    let SourceFormInitial {
        editing_path,
        name: initial_name,
        source_type: initial_type,
        source_uri: initial_uri,
        content: initial_content,
    } = initial;
    let title = if editing_path.is_empty() {
        "添加配置"
    } else {
        "编辑配置"
    };
    let normalized_type = match initial_type.as_str() {
        "file" => "file".to_string(),
        "content" => "content".to_string(),
        _ => "http".to_string(),
    };
    let name_input = cx.new(|cx| {
        let mut state = InputState::new(window, cx).placeholder("留空自动生成随机文件名");
        state.set_value(initial_name, window, cx);
        state
    });
    let uri_input = cx.new(|cx| {
        let mut state = InputState::new(window, cx).placeholder(if normalized_type == "file" {
            "请选择本地 YAML 文件"
        } else {
            "https://..."
        });
        state.set_value(initial_uri, window, cx);
        state
    });
    let content_editor = cx.new(|cx| {
        let mut state = EditorState::new(window, cx).language("yaml");
        state.set_value(initial_content, window, cx);
        state
    });
    let body = cx.new(|_| SourceFormBody {
        name_input,
        uri_input,
        content_editor,
        source_type: normalized_type,
    });
    let submit = Rc::new(on_submit);
    window.open_dialog(cx, move |dialog, _, _| {
        let body = body.clone();
        let submit = Rc::clone(&submit);
        let editing_path = editing_path.clone();
        dialog
            .w(px(580.0))
            .title(title)
            .child(body.clone())
            .footer(
                DialogFooter::new()
                    .child(
                        Button::new("source-form-cancel")
                            .ghost()
                            .cursor_pointer()
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("source-form-save")
                            .primary()
                            .cursor_pointer()
                            .label("保存")
                            .on_click(move |_, window, cx| {
                                let (name, source_type, source_uri, content) = {
                                    let b = body.read(cx);
                                    (
                                        b.name_input.read(cx).value().to_string(),
                                        b.source_type.clone(),
                                        b.uri_input.read(cx).value().to_string(),
                                        b.content_editor.read(cx).value().to_string(),
                                    )
                                };
                                submit(
                                    SourceFormPayload {
                                        editing_path: editing_path.clone(),
                                        name,
                                        source_type,
                                        source_uri,
                                        content,
                                    },
                                    cx,
                                );
                                window.close_dialog(cx);
                            }),
                    ),
            )
    });
}
