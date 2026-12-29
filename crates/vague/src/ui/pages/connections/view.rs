// 连接页视图：官方 TabBar(segmented)、Input+prefix 搜索、DataTable 容器与详情弹窗。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::assets::IconName;
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::table::{DataTable, TableEvent, TableState};
use gpui_kit::component::{Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Styled as _,
    Window, canvas, div, px,
};

use super::projection::{detail_fields, record_for_identity};
use super::state::{
    ConnectionTab, ConnectionsRecorder, SharedConnectionsState, begin_operation,
    clear_history_local, finish_operation_state, lock_state, select_tab, set_query,
};
use super::table::ConnectionsTableDelegate;
use crate::service as business;
use crate::ui::bridge::{self, ToastKind};
use crate::ui::theme;

pub(crate) struct ConnectionsPageView {
    state: SharedConnectionsState,
    search_input: Entity<InputState>,
    table: Entity<TableState<ConnectionsTableDelegate>>,
}

impl ConnectionsPageView {
    pub(crate) fn new(
        recorder: &ConnectionsRecorder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let state = recorder.state();
        let initial_query = lock_state(&state).query.clone();
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("搜索主机或规则…"));
        if !initial_query.is_empty() {
            search_input.update(cx, |input, cx| {
                input.set_value(initial_query, window, cx);
            });
        }
        let state_for_search = Arc::clone(&state);
        cx.subscribe(&search_input, move |this, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                let query = input.read(cx).value().to_string();
                set_query(&state_for_search, query);
                this.sync_table(cx);
                cx.notify();
            }
        })
        .detach();

        let owner = cx.weak_entity();
        let table_state = Arc::clone(&state);
        let table = cx.new(|cx| {
            let mut delegate = ConnectionsTableDelegate::new(table_state, owner);
            delegate.sync_from_state();
            TableState::new(delegate, window, cx)
                .col_resizable(false)
                .row_selectable(false)
                .col_selectable(false)
        });
        cx.subscribe(&table, |_, table, event: &TableEvent, cx| {
            if matches!(event, TableEvent::RightClickedRow(Some(_))) {
                table.update(cx, |state, cx| {
                    state.set_right_clicked_row(None, cx);
                });
            }
        })
        .detach();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let pending = Arc::new(AtomicBool::new(false));
        let notifier_pending = Arc::clone(&pending);
        recorder.set_notifier(Arc::new(move || {
            if notifier_pending.swap(true, Ordering::AcqRel) {
                return;
            }
            let _ = tx.send(());
        }));
        cx.spawn(async move |this, cx| {
            while rx.recv().await.is_some() {
                let ok = this.update(cx, |view, cx| {
                    pending.store(false, Ordering::Release);
                    view.sync_table(cx);
                    cx.notify();
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            state,
            search_input,
            table,
        }
    }

    fn sync_table(&self, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            table.delegate_mut().sync_from_state();
            table.refresh(cx);
        });
    }

    pub(super) fn open_detail_dialog(
        &self,
        identity: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let rows = {
            let view = lock_state(&self.state);
            record_for_identity(&view, &identity).map_or_default(detail_fields)
        };
        if rows.is_empty() {
            return;
        }
        window.open_dialog(cx, move |dialog, _, cx| {
            let p = theme::palette(cx);
            let mut list = v_flex().gap_3().max_h(px(360.0)).overflow_y_scrollbar();
            for (label, value) in &rows {
                list = list.child(
                    v_flex()
                        .gap_1()
                        .child(div().text_xs().text_color(p.ink_subtle).child(*label))
                        .child(div().text_xs().text_color(p.ink).child(value.clone())),
                );
            }
            dialog.w(px(520.0)).title("连接详情").child(list)
        });
    }

    pub(super) fn close_connection(&self, identity: String, cx: &mut Context<Self>) {
        let Ok(id) = identity.parse::<u64>() else {
            return;
        };
        let Some((token, core_state, session_id)) = begin_operation(&self.state, Some(id)) else {
            return;
        };
        self.sync_table(cx);
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = business::close_connection(session_id, id)
                .await
                .map(|closed| {
                    if closed {
                        "关闭连接请求已发送".to_string()
                    } else {
                        "连接已关闭或不存在".to_string()
                    }
                });
            let _ = tx.send(result);
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            if let Ok(result) = rx.await
                && let Some((msg, ok)) = finish_operation_state(&state, token, core_state, result)
            {
                bridge::emit_toast(
                    msg,
                    if ok {
                        ToastKind::Success
                    } else {
                        ToastKind::Error
                    },
                );
                let _ = this.update(cx, |view, cx| {
                    view.sync_table(cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn close_all(&self, cx: &mut Context<Self>) {
        let Some((token, core_state, session_id)) = begin_operation(&self.state, None) else {
            return;
        };
        self.sync_table(cx);
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = business::close_all_connections(session_id)
                .await
                .map(|_| "关闭全部连接请求已发送".to_string());
            let _ = tx.send(result);
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            if let Ok(result) = rx.await
                && let Some((msg, ok)) = finish_operation_state(&state, token, core_state, result)
            {
                bridge::emit_toast(
                    msg,
                    if ok {
                        ToastKind::Success
                    } else {
                        ToastKind::Error
                    },
                );
                let _ = this.update(cx, |view, cx| {
                    view.sync_table(cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }
}

impl Render for ConnectionsPageView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (count, busy) = {
            let delegate = self.table.read(cx).delegate();
            (delegate.rows.len(), delegate.busy)
        };
        let tab = lock_state(&self.state).selected_tab;

        let primary_action = if tab == ConnectionTab::Active {
            Button::new("conn-close-all")
                .ghost()
                .cursor_pointer()
                .icon(IconName::X)
                .tooltip("关闭所有连接")
                .disabled(busy || count == 0)
                .on_click(cx.listener(|this, _, _, cx| this.close_all(cx)))
        } else {
            Button::new("conn-clear-history")
                .ghost()
                .cursor_pointer()
                .icon(IconName::Trash)
                .tooltip("清空历史记录")
                .disabled(busy || count == 0)
                .on_click(cx.listener(|this, _, _, cx| {
                    if clear_history_local(&this.state) {
                        bridge::emit_toast("已清空历史连接", ToastKind::Success);
                        this.sync_table(cx);
                        cx.notify();
                    }
                }))
        };

        let active_tab_index = usize::from(tab == ConnectionTab::Closed);
        let entity_for_tab = cx.entity().clone();
        let tab_bar = TabBar::new("conn-tabs")
            .segmented()
            .selected_index(active_tab_index)
            .child(Tab::new().label("活动中").cursor_pointer())
            .child(Tab::new().label("已关闭").cursor_pointer())
            .on_click(move |index, _, cx| {
                let next = if *index == 0 {
                    ConnectionTab::Active
                } else {
                    ConnectionTab::Closed
                };
                entity_for_tab.update(cx, |this, cx| {
                    select_tab(&this.state, next);
                    this.sync_table(cx);
                    cx.notify();
                });
            });

        let search = div().flex_1().min_w_0().child(
            Input::new(&self.search_input)
                .cleanable(true)
                .prefix(Icon::new(IconName::Search).small()),
        );

        let table_for_measure = self.table.clone();
        let width_probe = canvas(
            move |bounds, _, cx| {
                let measured = bounds.size.width.as_f32();
                if measured <= 0.0 {
                    return;
                }
                let prev = table_for_measure.read(cx).delegate().table_width;
                if (measured - prev).abs() > 1.0 {
                    let table = table_for_measure.clone();
                    cx.defer(move |cx| {
                        table.update(cx, |table, cx| {
                            table.delegate_mut().table_width = measured;
                            table.refresh(cx);
                        });
                    });
                }
            },
            |_, _, _, _| {},
        )
        .size_full()
        .absolute()
        .inset_0();

        v_flex()
            .size_full()
            .px_4()
            .pt_3()
            .pb_4()
            .gap_2()
            .child(h_flex().w_full().child(tab_bar))
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .items_center()
                    .child(search)
                    .child(primary_action),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(width_probe)
                    .child(
                        DataTable::new(&self.table)
                            .large()
                            .stripe(false)
                            .bordered(false)
                            .scrollbar_visible(true, false),
                    ),
            )
    }
}
