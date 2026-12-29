// 规则页视图：使用官方 DataTable 零复制渲染万级规则。

use std::sync::Arc;

use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, v_flex};
use gpui_kit::{
    App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, Styled as _, Window, canvas, div, px,
};

use super::{SharedRulesState, begin_refresh, clear_runtime, finish_refresh, sort_rules};
use crate::service as business;
use crate::ui::bridge;
use crate::ui::components::overflow_text::overflow_text;

use vague_ipc::RuleSnapshotEntry;

struct RulesTableDelegate {
    state: SharedRulesState,
    rules: Arc<[RuleSnapshotEntry]>,
    error: String,
    loading: bool,
    table_width: f32,
}

impl RulesTableDelegate {
    fn new(state: SharedRulesState) -> Self {
        Self {
            state,
            rules: Arc::from([]),
            error: String::new(),
            loading: false,
            table_width: 0.0,
        }
    }

    fn column_widths(&self) -> (f32, f32, f32) {
        let base = if self.table_width > 1.0 {
            self.table_width - 2.0
        } else {
            700.0
        };
        let available = base.max(360.0);
        let type_w = (available * 0.24).clamp(110.0, 220.0);
        let outbound_w = (available * 0.20).clamp(100.0, 200.0);
        let payload_w = (available - type_w - outbound_w).max(150.0);
        (payload_w, type_w, outbound_w)
    }

    fn sync_from_state(&mut self) {
        let view = bridge::lock_unpoisoned(&self.state);
        self.rules = Arc::clone(&view.rules);
        self.error = view.error.clone();
        self.loading = view.loading;
    }
}

impl TableDelegate for RulesTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        3
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rules.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        let (payload_w, type_w, outbound_w) = self.column_widths();
        match col_ix {
            0 => Column::new("payload", "规则内容").width(px(payload_w)).min_width(px(120.0)),
            1 => Column::new("type", "规则类型").width(px(type_w)).min_width(px(90.0)),
            _ => Column::new("outbound", "指向代理").width(px(outbound_w)).min_width(px(80.0)),
        }
    }

    fn render_header(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> gpui_kit::Stateful<gpui_kit::Div> {
        div()
            .id("header")
            .rounded_t(cx.theme().radius)
            .bg(cx.theme().secondary)
    }

    fn render_th(
        &mut self,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let name = self.column(col_ix, cx).name;
        div()
            .w_full()
            .h_full()
            .flex()
            .items_center()
            // Size::Large 会给单元格套 text_base()，表头显式保持 text_sm()。
            .text_sm()
            .child(name)
    }

    fn render_last_empty_col(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div().w_0().h_full()
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(rule) = self.rules.get(row_ix) else {
            return div().into_any_element();
        };
        let (id_prefix, text) = match col_ix {
            0 => ("rule-payload", rule.payload.clone()),
            1 => ("rule-type", rule.rule_type.clone()),
            _ => ("rule-outbound", rule.outbound.clone()),
        };
        let fg = cx.theme().muted_foreground;
        div()
            .w_full()
            .min_w_0()
            .child(overflow_text((id_prefix, row_ix), text, px(12.0), fg, None))
            .into_any_element()
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let (msg, color) = if !self.error.is_empty() {
            (self.error.clone(), cx.theme().danger)
        } else if !self.loading {
            ("暂无规则".to_string(), cx.theme().muted_foreground)
        } else {
            (String::new(), cx.theme().muted_foreground)
        };
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .text_color(color)
            .child(msg)
            .into_any_element()
    }
}

pub(crate) struct RulesPageView {
    state: SharedRulesState,
    table: Entity<TableState<RulesTableDelegate>>,
}

impl RulesPageView {
    pub(crate) fn new(
        state: SharedRulesState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let table_state = Arc::clone(&state);
        let table = cx.new(|cx| {
            let mut delegate = RulesTableDelegate::new(table_state);
            delegate.sync_from_state();
            TableState::new(delegate, window, cx)
                .col_resizable(false)
                .sortable(false)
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
        let mut view = Self { state, table };
        view.on_enter(cx);
        view
    }

    pub(crate) fn on_enter(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if !core_state.running || !core_state.is_current() {
            clear_runtime(&self.state, core_state);
            self.sync_table(cx);
            cx.notify();
            return;
        }
        let state_changed = bridge::lock_unpoisoned(&self.state).core_state != core_state;
        if state_changed {
            clear_runtime(&self.state, core_state);
        }
        self.refresh_async(cx);
    }

    fn sync_table(&self, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            table.delegate_mut().sync_from_state();
            table.refresh(cx);
        });
    }

    fn refresh_async(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if !core_state.running || !core_state.is_current() {
            clear_runtime(&self.state, core_state);
            self.sync_table(cx);
            cx.notify();
            return;
        }
        let token = begin_refresh(&self.state, core_state);
        self.sync_table(cx);
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = business::get_rules().await.map(sort_rules);
            if let Err(error) = &result {
                crate::log::error(format_args!("加载规则数据失败：{error}"));
            }
            let _ = tx.send(result);
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok(result) = rx.await else {
                return;
            };
            let updated = finish_refresh(&state, token, core_state, result);
            if updated {
                let _ = this.update(cx, |view, cx| {
                    view.sync_table(cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }
}

impl Render for RulesPageView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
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

        v_flex().size_full().p_4().child(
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
