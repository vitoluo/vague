// 连接页表格委托：动态列宽、表头点击排序、跨列副信息行与单行操作按钮。

use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::table::{Column, ColumnSort, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme as _, Disableable as _, Sizable as _};
use gpui_kit::{
    App, Context, Edges, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, WeakEntity, Window, div, px,
};

use super::projection::{VisibleConnection, connection_host, secondary_text, visible_connections};
use super::state::{
    SharedConnectionsState, SortColumn, SortDirection, SortState, lock_state,
    remove_history_local, sort_by_column,
};
use super::view::ConnectionsPageView;
use crate::ui::bridge::{self, ToastKind, format_bytes, format_rate};
use crate::ui::components::overflow_text::overflow_text;

pub(super) struct ConnectionsTableDelegate {
    pub(super) state: SharedConnectionsState,
    pub(super) owner: WeakEntity<ConnectionsPageView>,
    pub(super) rows: Arc<[VisibleConnection]>,
    pub(super) busy: bool,
    pub(super) sort: SortState,
    pub(super) table_width: f32,
}

impl ConnectionsTableDelegate {
    pub(super) fn new(
        state: SharedConnectionsState,
        owner: WeakEntity<ConnectionsPageView>,
    ) -> Self {
        Self {
            state,
            owner,
            rows: Arc::from([]),
            busy: false,
            sort: SortState::default(),
            table_width: 0.0,
        }
    }

    fn column_widths(&self) -> [f32; 6] {
        let base = if self.table_width > 1.0 {
            self.table_width - 2.0
        } else {
            760.0
        };
        let available = base.max(420.0);
        let action_w = 48.0;
        let remain = (available - action_w).max(372.0);
        if remain >= 560.0 {
            let dl_rate_w = 92.0;
            let ul_rate_w = 92.0;
            let dl_total_w = 88.0;
            let ul_total_w = 88.0;
            let host_w = (remain - dl_rate_w - ul_rate_w - dl_total_w - ul_total_w).max(200.0);
            [host_w, dl_rate_w, ul_rate_w, dl_total_w, ul_total_w, action_w]
        } else {
            let scale = remain / 560.0;
            let dl_rate_w = (92.0 * scale).max(60.0);
            let ul_rate_w = (92.0 * scale).max(60.0);
            let dl_total_w = (88.0 * scale).max(58.0);
            let ul_total_w = (88.0 * scale).max(58.0);
            let host_w = (remain - dl_rate_w - ul_rate_w - dl_total_w - ul_total_w).max(120.0);
            [host_w, dl_rate_w, ul_rate_w, dl_total_w, ul_total_w, action_w]
        }
    }

    fn sort_column_for(col_ix: usize) -> Option<SortColumn> {
        match col_ix {
            0 => Some(SortColumn::Host),
            1 => Some(SortColumn::DownloadRate),
            2 => Some(SortColumn::UploadRate),
            3 => Some(SortColumn::Download),
            4 => Some(SortColumn::Upload),
            _ => None,
        }
    }

    pub(super) fn sync_from_state(&mut self) -> (usize, bool) {
        let view = lock_state(&self.state);
        self.rows = Arc::from(visible_connections(&view));
        self.busy = view.busy;
        self.sort = view.sort;
        (self.rows.len(), self.busy)
    }
}

impl TableDelegate for ConnectionsTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        6
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        let widths = self.column_widths();
        let sort_for = |target: SortColumn| {
            if self.sort.column == Some(target) {
                match self.sort.direction {
                    SortDirection::Asc => ColumnSort::Ascending,
                    SortDirection::Desc => ColumnSort::Descending,
                }
            } else {
                ColumnSort::Default
            }
        };
        // Size::Large 默认行高 40px、上下内边距各 8px，压缩垂直内边距以容纳双行信息。
        let data_paddings = Edges {
            top: px(3.0),
            bottom: px(3.0),
            left: px(12.0),
            right: px(12.0),
        };
        let action_paddings = Edges {
            top: px(3.0),
            bottom: px(3.0),
            left: px(4.0),
            right: px(4.0),
        };
        match col_ix {
            0 => Column::new("host", "主机")
                .width(px(widths[0]))
                .min_width(px(120.0))
                .paddings(data_paddings)
                .sort(sort_for(SortColumn::Host)),
            1 => Column::new("dl_rate", "下载速度")
                .width(px(widths[1]))
                .min_width(px(60.0))
                .paddings(data_paddings)
                .sort(sort_for(SortColumn::DownloadRate)),
            2 => Column::new("ul_rate", "上传速度")
                .width(px(widths[2]))
                .min_width(px(60.0))
                .paddings(data_paddings)
                .sort(sort_for(SortColumn::UploadRate)),
            3 => Column::new("dl_total", "下载量")
                .width(px(widths[3]))
                .min_width(px(58.0))
                .paddings(data_paddings)
                .sort(sort_for(SortColumn::Download)),
            4 => Column::new("ul_total", "上传量")
                .width(px(widths[4]))
                .min_width(px(58.0))
                .paddings(data_paddings)
                .sort(sort_for(SortColumn::Upload)),
            _ => Column::new("action", "")
                .width(px(widths[5]))
                .min_width(px(44.0))
                .paddings(action_paddings),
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
        let col = self.column(col_ix, cx);
        let name = col.name;
        let Some(sort_col) = Self::sort_column_for(col_ix) else {
            return div().w_full().text_sm().child(name).into_any_element();
        };
        div()
            .id(SharedString::from(format!("conn-th-{}", col.key)))
            .w_full()
            .h_full()
            .flex()
            .items_center()
            .text_sm()
            .cursor_pointer()
            .child(name)
            .on_click(cx.listener(move |table, _, _, cx| {
                sort_by_column(&table.delegate().state, sort_col);
                table.delegate_mut().sync_from_state();
                table.refresh(cx);
                cx.notify();
            }))
            .into_any_element()
    }

    fn render_last_empty_col(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div().w_0().h_full()
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        _sort: ColumnSort,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        let Some(column) = Self::sort_column_for(col_ix) else {
            return;
        };
        sort_by_column(&self.state, column);
        self.sync_from_state();
        cx.notify();
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> gpui_kit::Stateful<gpui_kit::Div> {
        let Some(item) = self.rows.get(row_ix) else {
            return div().id(("row", row_ix));
        };
        let id = item.identity.clone();
        let sub = secondary_text(&item.record);
        let row_muted = cx.theme().muted_foreground;
        let widths = self.column_widths();
        let data_span_w =
            (widths[0] + widths[1] + widths[2] + widths[3] + widths[4] - 24.0).max(widths[0]);
        let click_owner = self.owner.clone();
        let click_id = id.clone();

        div()
            .id(SharedString::from(format!("conn-row-{id}")))
            .relative()
            .cursor_pointer()
            .on_click(move |_, window, cx| {
                let target_id = click_id.clone();
                let _ = click_owner.update(cx, |view, cx| {
                    view.open_detail_dialog(target_id, window, cx);
                });
            })
            .child(
                div()
                    .absolute()
                    .left(px(12.0))
                    .bottom(px(3.0))
                    .w(px(data_span_w))
                    .child(overflow_text(
                        SharedString::from(format!("conn-sub-{id}")),
                        sub,
                        px(10.0),
                        row_muted,
                        None,
                    )),
            )
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(item) = self.rows.get(row_ix) else {
            return div().into_any_element();
        };
        let id = item.identity.clone();
        let row_fg = cx.theme().foreground;
        let row_muted = cx.theme().muted_foreground;

        match col_ix {
            0 => {
                let host = connection_host(&item.record).into_owned();
                div()
                    .w_full()
                    .h_full()
                    .flex()
                    .items_start()
                    .child(overflow_text(
                        SharedString::from(format!("conn-host-{id}")),
                        host,
                        px(12.0),
                        row_fg,
                        None,
                    ))
                    .into_any_element()
            }
            1 => div()
                .w_full()
                .h_full()
                .flex()
                .items_start()
                .text_xs()
                .text_color(row_muted)
                .child(format_rate(item.record.download_rate as f64))
                .into_any_element(),
            2 => div()
                .w_full()
                .h_full()
                .flex()
                .items_start()
                .text_xs()
                .text_color(row_muted)
                .child(format_rate(item.record.upload_rate as f64))
                .into_any_element(),
            3 => div()
                .w_full()
                .h_full()
                .flex()
                .items_start()
                .text_xs()
                .text_color(row_muted)
                .child(format_bytes(item.record.download_bytes))
                .into_any_element(),
            4 => div()
                .w_full()
                .h_full()
                .flex()
                .items_start()
                .text_xs()
                .text_color(row_muted)
                .child(format_bytes(item.record.upload_bytes))
                .into_any_element(),
            _ => {
                let action_state = Arc::clone(&self.state);
                let owner = self.owner.clone();
                let busy = self.busy;
                let is_history = id.starts_with("history-");
                div()
                    .w_full()
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        Button::new(SharedString::from(format!("conn-act-{id}")))
                            .xsmall()
                            .ghost()
                            .cursor_pointer()
                            .icon(IconName::X)
                            .tooltip(if is_history {
                                "移除历史"
                            } else {
                                "关闭连接"
                            })
                            .disabled(busy)
                            .on_click(move |_, _, cx| {
                                cx.stop_propagation();
                                if is_history {
                                    if remove_history_local(&action_state, &id) {
                                        bridge::emit_toast("已移除历史连接", ToastKind::Success);
                                        let _ = owner.update(cx, |_, cx| cx.notify());
                                    }
                                } else {
                                    let action_id = id.clone();
                                    let _ = owner.update(cx, |view, cx| {
                                        view.close_connection(action_id, cx);
                                    });
                                }
                            }),
                    )
                    .into_any_element()
            }
        }
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(cx.theme().muted_foreground)
            .child("暂无连接")
            .into_any_element()
    }
}
