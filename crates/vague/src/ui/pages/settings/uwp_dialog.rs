// Windows UWP 回环代理弹框视图：对齐旧版 settings.slint（搜索过滤 + FormRow/Switch 列表 + 分隔线）。

use std::sync::Arc;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, v_flex};
use gpui_kit::{
    App, AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Styled as _,
    Window, div, px,
};

use super::dialog::{UwpSaveBegin, begin_uwp_save, finish_uwp_save_state};
use super::{SharedSettingsState, lock_state};
use crate::ui::bridge::{self, ToastKind};
use crate::ui::components::form_row::form_row_with_separator;
use crate::ui::theme;

struct UwpDialogBody {
    state: SharedSettingsState,
    search: Entity<InputState>,
    query: String,
    apps: Vec<crate::desktop::UwpApp>,
}

impl UwpDialogBody {
    fn new(
        state: SharedSettingsState,
        apps: Vec<crate::desktop::UwpApp>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索应用名称"));
        cx.subscribe(&search, |this, entity, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.query = entity.read(cx).value().trim().to_lowercase();
                cx.notify();
            }
        })
        .detach();
        Self {
            state,
            search,
            query: String::new(),
            apps,
        }
    }
}

impl Render for UwpDialogBody {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::palette(cx);
        let (draft, busy) = {
            let view = lock_state(&self.state);
            (
                view.uwp_draft.clone(),
                view.operation_busy || view.applying_settings,
            )
        };
        let filtered: Vec<&crate::desktop::UwpApp> = self
            .apps
            .iter()
            .filter(|app| {
                self.query.is_empty()
                    || app.name.to_lowercase().contains(&self.query)
                    || app
                        .package_family_name
                        .to_lowercase()
                        .contains(&self.query)
            })
            .collect();

        let content = if filtered.is_empty() {
            div()
                .py_6()
                .text_center()
                .text_sm()
                .text_color(p.ink_subtle)
                .child("暂无匹配应用")
                .into_any_element()
        } else {
            let total = filtered.len();
            let mut list = v_flex().w_full().max_h(px(300.0)).overflow_y_scrollbar();
            for (idx, app) in filtered.into_iter().enumerate() {
                let pkg = app.package_family_name.clone();
                let checked = draft.contains(&pkg);
                let state = Arc::clone(&self.state);
                let entity = cx.entity().clone();
                let has_separator = idx + 1 < total;
                list = list.child(form_row_with_separator(
                    app.name.clone(),
                    None,
                    has_separator,
                    Switch::new(("uwp-app", idx))
                        .checked(checked)
                        .disabled(busy)
                        .cursor_pointer()
                        .on_change(move |_, _, cx| {
                            {
                                let mut view = lock_state(&state);
                                if view.uwp_draft.contains(&pkg) {
                                    view.uwp_draft.retain(|v| v != &pkg);
                                } else {
                                    view.uwp_draft.push(pkg.clone());
                                }
                            }
                            entity.update(cx, |_, cx| cx.notify());
                        }),
                    cx,
                ));
            }
            list.into_any_element()
        };

        v_flex()
            .w_full()
            .gap_3()
            .child(Input::new(&self.search))
            .child(content)
    }
}

pub(super) fn open_uwp_dialog(
    state: SharedSettingsState,
    apps: Vec<crate::desktop::UwpApp>,
    window: &mut Window,
    cx: &mut App,
) {
    let body = cx.new(|cx| UwpDialogBody::new(Arc::clone(&state), apps, window, cx));
    window.open_dialog(cx, move |dialog, _, _| {
        let body = body.clone();
        let st_save = Arc::clone(&state);
        let busy = {
            let view = lock_state(&st_save);
            view.operation_busy || view.applying_settings
        };
        dialog
            .w(px(520.0))
            .title("UWP 回环代理")
            .child(body)
            .footer(
                DialogFooter::new()
                    .child(
                        Button::new("uwp-cancel")
                            .ghost()
                            .cursor_pointer()
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("uwp-save")
                            .primary()
                            .cursor_pointer()
                            .label("保存")
                            .disabled(busy)
                            .on_click(move |_, window, cx| {
                                let (current, changes, save_token) = match begin_uwp_save(&st_save)
                                {
                                    UwpSaveBegin::Busy => return,
                                    UwpSaveBegin::NoChanges => {
                                        window.close_dialog(cx);
                                        return;
                                    }
                                    UwpSaveBegin::Started(plan) => plan,
                                };
                                cx.refresh_windows();
                                let (tx, rx) = tokio::sync::oneshot::channel();
                                crate::runtime::spawn_blocking(move || {
                                    let _ = tx.send(crate::desktop::set_uwp_loopback_batch(
                                        &changes,
                                    ));
                                });
                                let st_done = Arc::clone(&st_save);
                                window
                                    .spawn(cx, async move |cx| {
                                        let Ok(res) = rx.await else {
                                            let should_report = {
                                                let mut view = lock_state(&st_done);
                                                if view.uwp_token == save_token {
                                                    view.operation_busy = false;
                                                    true
                                                } else {
                                                    false
                                                }
                                            };
                                            if should_report {
                                                crate::log::warning(format_args!(
                                                    "保存 UWP 回环设置任务意外终止，已复位忙碌状态"
                                                ));
                                                let _ = cx.update(|window, cx| {
                                                    bridge::show_toast(
                                                        window,
                                                        cx,
                                                        "UWP 回环设置任务意外终止，请重试",
                                                        ToastKind::Error,
                                                    );
                                                    cx.refresh_windows();
                                                });
                                            }
                                            return;
                                        };
                                        if let Some(outcome) =
                                            finish_uwp_save_state(&st_done, save_token, current, res)
                                        {
                                            let _ = cx.update(|window, cx| {
                                                match outcome {
                                                    Ok(()) => {
                                                        window.close_dialog(cx);
                                                        bridge::show_toast(
                                                            window,
                                                            cx,
                                                            "UWP 回环设置已更新",
                                                            ToastKind::Success,
                                                        );
                                                    }
                                                    Err(err) => bridge::show_toast(
                                                        window,
                                                        cx,
                                                        &format!("UWP 回环设置失败：{err}"),
                                                        ToastKind::Error,
                                                    ),
                                                }
                                                cx.refresh_windows();
                                            });
                                        }
                                    })
                                    .detach();
                            }),
                    ),
            )
    });
}
