// 配置页弹窗：编辑元信息、YAML 内容编辑（文件/内容型）与只读运行配置预览。

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::{Editor, EditorState};
use gpui_kit::{
    AppContext as _, ClipboardItem, Context, ParentElement as _, Styled as _, Window, px,
};

use super::SharedConfigState;
use super::persistence::load_editable_content_blocking;
use super::snapshot::display_name;
use super::view::ConfigPageView;
use crate::clash::core;
use crate::config::app_config::{ConfigEntry, SourceType};
use crate::service::source;
use crate::ui::bridge::{self, ToastKind};
use crate::ui::components::source_form_dialog::{SourceFormInitial, open_source_form_dialog};

pub(super) fn open_edit_info_dialog(
    state: &SharedConfigState,
    entry: ConfigEntry,
    window: &mut Window,
    cx: &mut Context<ConfigPageView>,
) {
    let src_type = source::source_type_name(entry.source_type).to_string();
    if entry.source_type == SourceType::Content {
        let root = bridge::lock_unpoisoned(state).root.clone();
        let path = entry.path.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(load_editable_content_blocking(&root, &path));
        });
        let entity = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                let Ok(result) = rx.await else {
                    return;
                };
                let _ = cx.update(|window, cx| match result {
                    Ok(content) => {
                        open_source_form_dialog(
                            SourceFormInitial {
                                editing_path: entry.path.clone(),
                                name: entry.name.clone(),
                                source_type: src_type.clone(),
                                source_uri: entry.source_uri.clone(),
                                content,
                            },
                            move |payload, cx| {
                                entity.update(cx, |view, cx| view.submit_form(payload, cx));
                            },
                            window,
                            cx,
                        );
                    }
                    Err(err) => bridge::show_toast(window, cx, &err, ToastKind::Error),
                });
            })
            .detach();
        return;
    }
    let entity = cx.entity().clone();
    open_source_form_dialog(
        SourceFormInitial {
            editing_path: entry.path,
            name: entry.name,
            source_type: src_type,
            source_uri: entry.source_uri,
            content: String::new(),
        },
        move |payload, cx| {
            entity.update(cx, |view, cx| view.submit_form(payload, cx));
        },
        window,
        cx,
    );
}

pub(super) fn open_edit_content_dialog(
    state: &SharedConfigState,
    entry: ConfigEntry,
    window: &mut Window,
    cx: &mut Context<ConfigPageView>,
) {
    let title = format!("编辑内容 - {}", display_name(&entry));
    let path = entry.path.clone();
    let root = bridge::lock_unpoisoned(state).root.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::runtime::spawn_blocking(move || {
        let _ = tx.send(load_editable_content_blocking(&root, &path));
    });
    let entity = cx.entity().clone();
    window
        .spawn(cx, async move |cx| {
            let Ok(result) = rx.await else {
                bridge::emit_toast("读取配置内容任务异常中断", ToastKind::Error);
                return;
            };
            let _ = cx.update(|window, cx| match result {
                Ok(content) => {
                    let editor_state = cx.new(|cx| {
                        let mut state = EditorState::new(window, cx).language("yaml");
                        state.set_value(content, window, cx);
                        state
                    });
                    let save_path = entry.path.clone();
                    let save_entity = entity.clone();
                    window.open_dialog(cx, move |dialog, _, _| {
                        let state = editor_state.clone();
                        let path_for_save = save_path.clone();
                        let ent_for_save = save_entity.clone();
                        dialog
                            .w(px(640.0))
                            .title(title.clone())
                            .child(Editor::new(&state).h(px(360.0)))
                            .footer(
                                DialogFooter::new()
                                    .child(
                                        Button::new("edit-content-cancel")
                                            .ghost()
                                            .cursor_pointer()
                                            .label("取消")
                                            .on_click(|_, window, cx| window.close_dialog(cx)),
                                    )
                                    .child(
                                        Button::new("edit-content-save")
                                            .primary()
                                            .cursor_pointer()
                                            .label("保存")
                                            .on_click(move |_, window, cx| {
                                                let updated = state.read(cx).value().to_string();
                                                ent_for_save.update(cx, |view, cx| {
                                                    view.save_edited_content(
                                                        path_for_save.clone(),
                                                        updated,
                                                        window,
                                                        cx,
                                                    );
                                                });
                                            }),
                                    ),
                            )
                    });
                }
                Err(err) => bridge::show_toast(window, cx, &err, ToastKind::Error),
            });
        })
        .detach();
}

pub(super) fn open_runtime_config_dialog(
    window: &mut Window,
    cx: &mut Context<ConfigPageView>,
) {
    let result = match core::get_controller_snapshot() {
        Ok(Some(snapshot)) if snapshot.is_current() => Ok(snapshot.config_yaml().to_owned()),
        Ok(Some(_)) => Err("核心状态已变化，请重试".to_string()),
        Ok(None) => Err("没有可展示的就绪核心内存配置".to_string()),
        Err(error) => Err(format!("读取运行配置失败：{error}")),
    };
    match result {
        Ok(content) => {
            let editor_state = cx.new(|cx| {
                let mut editor = EditorState::new(window, cx).language("yaml");
                editor.set_value(content.clone(), window, cx);
                editor
            });
            let copy_text = content;
            window.open_dialog(cx, move |dialog, _, _| {
                let text_for_copy = copy_text.clone();
                let editor = editor_state.clone();
                dialog
                    .w(px(640.0))
                    .title("运行配置")
                    .child(Editor::new(&editor).h(px(360.0)).readonly(true))
                    .footer(
                        DialogFooter::new()
                            .child(
                                Button::new("runtime-copy")
                                    .primary()
                                    .cursor_pointer()
                                    .label("复制")
                                    .on_click(move |_, window, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            text_for_copy.clone(),
                                        ));
                                        bridge::show_toast(
                                            window,
                                            cx,
                                            "已复制到剪贴板",
                                            ToastKind::Success,
                                        );
                                    }),
                            )
                            .child(
                                Button::new("runtime-close")
                                    .ghost()
                                    .cursor_pointer()
                                    .label("关闭")
                                    .on_click(|_, window, cx| {
                                        window.close_dialog(cx);
                                    }),
                            ),
                    )
            });
        }
        Err(err) => bridge::show_toast(window, cx, &err, ToastKind::Error),
    }
}
