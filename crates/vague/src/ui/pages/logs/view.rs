// 日志页视图：使用官方 TabBar(segmented)、Input+prefix 搜索、DropdownMenu(Action) 与 MessageScroller。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::component::message_scroller::{MessageScroller, MessageScrollerState};
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    Anchor, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, Styled as _, Window, actions, div, px,
};

use super::state::{
    LogLevel, LogTab, LogsRecorder, SharedLogsState, clear, lock_state, set_all_level, set_query,
    set_tab,
};
use crate::ui::components::dropdown_select::dropdown_select_button;
use crate::ui::theme;

actions!(
    logs_page,
    [
        SetLogLevelError,
        SetLogLevelWarning,
        SetLogLevelInfo,
        SetLogLevelDebug,
    ]
);

const TABS: &[(LogTab, &str)] = &[
    (LogTab::All, "all"),
    (LogTab::Error, "error"),
    (LogTab::Warning, "warning"),
    (LogTab::Info, "info"),
    (LogTab::Debug, "debug"),
];

pub(crate) struct LogsPageView {
    state: SharedLogsState,
    search_input: Entity<InputState>,
    scroller: Entity<MessageScrollerState>,
    last_filter: (LogTab, LogLevel, String),
    last_seqs: Vec<u64>,
}

impl LogsPageView {
    pub(crate) fn new(
        recorder: &LogsRecorder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let state = recorder.state();
        let (initial_tab, initial_level, initial_query, initial_seqs) = {
            let view = lock_state(&state);
            let seqs: Vec<u64> = view.visible_records().iter().map(|r| r.sequence).collect();
            (
                view.selected_tab,
                view.all_level,
                view.query.clone(),
                seqs,
            )
        };
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("搜索日志"));
        if !initial_query.is_empty() {
            search_input.update(cx, |input, cx| {
                input.set_value(initial_query.clone(), window, cx);
            });
        }
        let state_for_search = Arc::clone(&state);
        cx.subscribe(&search_input, move |this, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                let query = input.read(cx).value().to_string();
                set_query(&state_for_search, query);
                this.sync_scroller(cx);
                cx.notify();
            }
        })
        .detach();

        let initial_count = initial_seqs.len();
        let scroller = cx.new(|cx| MessageScrollerState::new(initial_count, cx));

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
                    view.sync_scroller(cx);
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
            scroller,
            last_filter: (initial_tab, initial_level, initial_query),
            last_seqs: initial_seqs,
        }
    }

    fn sync_scroller(&mut self, cx: &mut Context<Self>) {
        let (filter, visible) = {
            let view = lock_state(&self.state);
            (
                (view.selected_tab, view.all_level, view.query.clone()),
                view.visible_records(),
            )
        };
        let count = visible.len();
        let current_count = self.scroller.read(cx).item_count();
        let filter_changed = self.last_filter != filter;
        if filter_changed
            || count == 0
            || self.last_seqs.is_empty()
            || current_count != self.last_seqs.len()
        {
            let changed = filter_changed || current_count != count;
            if changed {
                self.scroller.update(cx, |s, cx| s.reset(count, cx));
            }
            self.last_filter = filter;
            self.last_seqs = visible.iter().map(|r| r.sequence).collect();
            return;
        }

        let Some(new_first) = visible.first().map(|r| r.sequence) else {
            return;
        };
        let Some(&prev_last) = self.last_seqs.last() else {
            return;
        };

        let removed_front = self
            .last_seqs
            .iter()
            .take_while(|&&seq| seq < new_first)
            .count();
        let surviving = self.last_seqs.len().saturating_sub(removed_front);
        let added_back = visible
            .iter()
            .rev()
            .take_while(|r| r.sequence > prev_last)
            .count();

        let prefix_matches = surviving > 0
            && count == surviving + added_back
            && self
                .last_seqs
                .get(removed_front..)
                .is_some_and(|old_tail| {
                    old_tail
                        .iter()
                        .zip(visible.iter())
                        .all(|(&old_seq, rec)| old_seq == rec.sequence)
                });

        if !prefix_matches {
            self.scroller.update(cx, |s, cx| s.reset(count, cx));
        } else if removed_front > 0 || added_back > 0 {
            self.scroller.update(cx, |s, cx| {
                if removed_front > 0 {
                    s.splice(0..removed_front, 0, cx);
                }
                if added_back > 0 {
                    s.append(added_back, cx);
                }
            });
        }
        self.last_seqs = visible.iter().map(|r| r.sequence).collect();
    }

    fn apply_all_level(&mut self, level: LogLevel, cx: &mut Context<Self>) {
        set_all_level(&self.state, level);
        self.sync_scroller(cx);
        cx.notify();
    }
}

impl Render for LogsPageView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (tab, all_level, visible) = {
            let view = lock_state(&self.state);
            (view.selected_tab, view.all_level, view.visible_records())
        };
        let count = visible.len();

        let p = theme::palette(cx);
        let primary_hover = cx.theme().primary_hover;
        let visible_arc = Arc::new(visible);

        let body: gpui_kit::AnyElement = if count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .text_color(p.ink_subtle)
                .child("暂无日志")
                .into_any_element()
        } else {
            let records = Arc::clone(&visible_arc);
            let danger = p.danger;
            let warning = p.warning;
            let tertiary = p.ink_tertiary;
            let subtle = p.ink_subtle;
            let ink = p.ink;
            let hairline = p.hairline;
            let mut row_style = gpui_kit::StyleRefinement::default();
            row_style.padding.bottom = Some(px(0.0).into());
            row_style.padding.left = Some(px(0.0).into());
            row_style.padding.right = Some(px(0.0).into());
            let mut list_style = gpui_kit::StyleRefinement::default();
            list_style.padding.top = Some(px(0.0).into());
            list_style.padding.bottom = Some(px(0.0).into());

            MessageScroller::new("logs-scroller", self.scroller.clone(), move |idx, _, _| {
                let Some(record) = records.get(idx) else {
                    return div().into_any_element();
                };
                let level_color = match record.level {
                    LogLevel::Error => danger,
                    LogLevel::Warning => warning,
                    LogLevel::Info => primary_hover,
                    LogLevel::Debug => tertiary,
                };
                let mut row = v_flex().w_full().child(
                    h_flex()
                        .w_full()
                        .p_2()
                        .gap_2()
                        .items_center()
                        .text_xs()
                        .child(
                            div()
                                .w(px(64.0))
                                .flex_shrink_0()
                                .text_color(subtle)
                                .child(record.time.clone()),
                        )
                        .child(
                            div()
                                .w(px(56.0))
                                .flex_shrink_0()
                                .text_color(level_color)
                                .child(record.level.label()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(ink)
                                .child(record.message.clone()),
                        ),
                );
                if idx + 1 < count {
                    row = row.child(div().w_full().h(px(1.0)).bg(hairline));
                }
                row.into_any_element()
            })
            .with_list_style(list_style)
            .with_row_style(row_style)
            .with_jump_button_label("跳到最新")
            .with_jump_button_renderer(gpui_kit::Styled::cursor_pointer)
            .flex_1()
            .min_h_0()
            .into_any_element()
        };

        let selected_tab_index = TABS.iter().position(|(item, _)| *item == tab).unwrap_or(0);
        let entity_for_tab = cx.entity().clone();
        let tab_bar = TabBar::new("logs-tabs")
            .segmented()
            .selected_index(selected_tab_index)
            .children(
                TABS.iter()
                    .map(|(_, label)| Tab::new().label(*label).cursor_pointer()),
            )
            .on_click(move |index, _, cx| {
                if let Some(&(item, _)) = TABS.get(*index) {
                    entity_for_tab.update(cx, |this, cx| {
                        set_tab(&this.state, item);
                        this.sync_scroller(cx);
                        cx.notify();
                    });
                }
            });

        let all_level_filter = (tab == LogTab::All).then(|| {
            dropdown_select_button("log-all-level", all_level.label(), false)
                .w(px(108.0))
                .dropdown_menu_with_anchor(Anchor::TopLeft, move |menu, _, _| {
                    menu.menu_with_check(
                        "error",
                        all_level == LogLevel::Error,
                        Box::new(SetLogLevelError),
                    )
                    .menu_with_check(
                        "warning",
                        all_level == LogLevel::Warning,
                        Box::new(SetLogLevelWarning),
                    )
                    .menu_with_check(
                        "info",
                        all_level == LogLevel::Info,
                        Box::new(SetLogLevelInfo),
                    )
                    .menu_with_check(
                        "debug",
                        all_level == LogLevel::Debug,
                        Box::new(SetLogLevelDebug),
                    )
                })
        });

        let search = div().flex_1().min_w_0().child(
            Input::new(&self.search_input)
                .cleanable(true)
                .prefix(Icon::new(IconName::Search).small()),
        );

        v_flex()
            .size_full()
            .px_4()
            .pt_3()
            .pb_4()
            .gap_2()
            .on_action(cx.listener(|this, _: &SetLogLevelError, _, cx| {
                this.apply_all_level(LogLevel::Error, cx);
            }))
            .on_action(cx.listener(|this, _: &SetLogLevelWarning, _, cx| {
                this.apply_all_level(LogLevel::Warning, cx);
            }))
            .on_action(cx.listener(|this, _: &SetLogLevelInfo, _, cx| {
                this.apply_all_level(LogLevel::Info, cx);
            }))
            .on_action(cx.listener(|this, _: &SetLogLevelDebug, _, cx| {
                this.apply_all_level(LogLevel::Debug, cx);
            }))
            .child(h_flex().w_full().child(tab_bar))
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .items_center()
                    .child(search)
                    .children(all_level_filter)
                    .child(
                        Button::new("log-clear")
                            .ghost()
                            .cursor_pointer()
                            .icon(IconName::Trash)
                            .tooltip("清空日志")
                            .on_click(cx.listener(|this, _, _, cx| {
                                clear(&this.state);
                                this.sync_scroller(cx);
                                cx.notify();
                            })),
                    ),
            )
            .child(v_flex().flex_1().min_h_0().overflow_hidden().child(body))
    }
}
