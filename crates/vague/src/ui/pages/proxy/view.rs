// 代理页视图：策略组折叠卡片、节点选中态与单节点/整组延迟测速。

use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::{
    Animation, AnimationExt as _, Context, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, StatefulInteractiveElement as _, Styled as _, Transformation,
    Window, div, ease_in_out, percentage, prelude::FluentBuilder as _, px,
};

use super::actions::{
    ProxyListOrigin, RefreshPlan, finish_list_update, plan_refresh_request,
    prepare_selection_request, toggle_group,
};
use super::delay::{
    begin_group_delay_test, begin_node_delay_test, finish_group_delay_test, finish_node_delay_test,
};
use super::probe_sync::{is_list_token_current, load_probe_view_meta, sync_selected_probe_proxy};
use super::state::{LatencyState, SharedProxyState, clear_runtime};
use crate::clash::api;
use crate::consts::TEST_TIMEOUT_MS;
use crate::ui::bridge;
use crate::ui::components::overflow_text::overflow_text;
use crate::ui::components::responsive_grid::{content_available_width, responsive_grid};
use crate::ui::pages::probe_sync::{ProbeSyncEvent, ProbeSyncSink};
use crate::ui::theme;

pub(crate) struct ProxyPageView {
    state: SharedProxyState,
    probe_sync: ProbeSyncSink,
}

impl ProxyPageView {
    pub(crate) fn new(
        state: SharedProxyState,
        probe_sync: ProbeSyncSink,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut view = Self { state, probe_sync };
        view.on_enter(cx);
        view
    }

    pub(crate) fn on_enter(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if !core_state.running || !core_state.is_current() {
            clear_runtime(&self.state, core_state);
            cx.notify();
            return;
        }
        self.refresh_async(cx);
    }

    pub(crate) fn refresh_async(&mut self, cx: &mut Context<Self>) {
        let core_state = *crate::event::subscribe_core_state().borrow();
        if !core_state.running || !core_state.is_current() {
            clear_runtime(&self.state, core_state);
            cx.notify();
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        let state = Arc::clone(&self.state);
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let meta = load_probe_view_meta(root).await;
            let token = match plan_refresh_request(&state, core_state, &meta) {
                RefreshPlan::Skip => return,
                RefreshPlan::Fetch(token) => token,
            };
            let result = api::get_proxies().await;
            if let Err(error) = &result {
                crate::log::error(format_args!("加载代理数据失败：{error}"));
            }
            let _ = tx.send((token, result, meta));
        });
        let finish_state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok((token, result, meta)) = rx.await else {
                return;
            };
            if finish_list_update(
                &finish_state,
                token,
                core_state,
                ProxyListOrigin::Refresh,
                result,
                meta,
            ) {
                let _ = this.update(cx, |_, cx| cx.notify());
            }
        })
        .detach();
    }

    fn select_node(&mut self, group_index: usize, node_index: usize, cx: &mut Context<Self>) {
        let Some((group_name, node_name, token, core_state, root)) =
            prepare_selection_request(&self.state, group_index, node_index)
        else {
            return;
        };
        cx.notify();
        let state = Arc::clone(&self.state);
        let sink = self.probe_sync.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = match api::select_proxy(&group_name, &node_name).await {
                Ok(()) => api::get_proxies().await,
                Err(error) => Err(error),
            };
            let synced_target = match &result {
                Ok((_, Some(probe_group)))
                    if probe_group == &group_name
                        && is_list_token_current(&state, token, core_state)
                        && sync_selected_probe_proxy(node_name.clone()).await =>
                {
                    Some(node_name)
                }
                _ => None,
            };
            let meta = load_probe_view_meta(root).await;
            let _ = tx.send((result, meta, synced_target));
        });
        let finish_state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok((result, meta, synced_target)) = rx.await else {
                return;
            };
            let applied = finish_list_update(
                &finish_state,
                token,
                core_state,
                ProxyListOrigin::Selection,
                result,
                meta,
            );
            if applied {
                if let Some(target) = synced_target {
                    sink.emit(ProbeSyncEvent::ProxySelected(target));
                }
                let _ = this.update(cx, |_, cx| cx.notify());
            }
        })
        .detach();
    }

    fn test_group(&mut self, group_index: usize, cx: &mut Context<Self>) {
        let Some((group_name, test_url, token, core_state)) =
            begin_group_delay_test(&self.state, group_index)
        else {
            return;
        };
        cx.notify();
        let task_group = group_name.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = api::get_group_delay(&task_group, &test_url, TEST_TIMEOUT_MS).await;
            let _ = tx.send(result);
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok(result) = rx.await else {
                return;
            };
            if !core_state.is_current() {
                return;
            }
            let updated = {
                let mut view = bridge::lock_unpoisoned(&state);
                finish_group_delay_test(&mut view, &group_name, token, result)
            };
            if updated {
                let _ = this.update(cx, |_, cx| cx.notify());
            }
        })
        .detach();
    }

    fn test_node(&mut self, group_index: usize, node_index: usize, cx: &mut Context<Self>) {
        let Some((group_name, node_name, test_url, token, core_state)) =
            begin_node_delay_test(&self.state, group_index, node_index)
        else {
            return;
        };
        cx.notify();
        let task_node = node_name.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let result = api::get_proxy_delay(&task_node, &test_url, TEST_TIMEOUT_MS).await;
            let _ = tx.send(result);
        });
        let state = Arc::clone(&self.state);
        cx.spawn(async move |this, cx| {
            let Ok(result) = rx.await else {
                return;
            };
            if !core_state.is_current() {
                return;
            }
            let updated = {
                let mut view = bridge::lock_unpoisoned(&state);
                finish_node_delay_test(&mut view, &group_name, &node_name, token, result)
            };
            if updated {
                let _ = this.update(cx, |_, cx| cx.notify());
            }
        })
        .detach();
    }
}

impl Render for ProxyPageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::palette(cx);
        let theme = cx.theme();
        let (groups, loading, error) = {
            let view = bridge::lock_unpoisoned(&self.state);
            (view.groups.clone(), view.loading, view.error.clone())
        };
        let border = p.edge_subtle;
        let hover_border = p.edge_hover;
        let card_bg = p.surface_1;
        let selected_bg = p.primary_soft;
        let fg = p.ink;
        let muted = p.ink_subtle;
        let primary = p.primary;
        let success = theme.success;
        let warning = theme.warning;
        let danger = theme.danger;
        let avail_w = content_available_width(window, 32.0);

        let mut list = v_flex().flex_1().gap_3().p_4().overflow_y_scrollbar();
        for (gi, group) in groups.iter().enumerate() {
            let group_open = group.open;
            let header = h_flex()
                .id(("proxy-group", gi))
                .relative()
                .w_full()
                .h(px(56.0))
                .px_4()
                .justify_between()
                .items_center()
                .rounded_xl()
                .border_1()
                .border_color(border)
                .bg(card_bg)
                .cursor_pointer()
                .hover(move |s| s.border_color(hover_border))
                .active(|s| s.top(px(1.0)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    toggle_group(&this.state, gi);
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_2()
                        .items_center()
                        .child(
                            div().min_w_0().flex_shrink(1.0).child(overflow_text(
                                ("proxy-group-name", gi),
                                group.name.clone(),
                                px(14.0),
                                fg,
                                Some(gpui_kit::FontWeight::SEMIBOLD),
                            )),
                        )
                        .child(
                            div().flex_1().min_w_0().child(overflow_text(
                                ("proxy-group-now", gi),
                                group.now.clone(),
                                px(12.0),
                                primary,
                                None,
                            )),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            Icon::new(IconName::ChevronRight)
                                .small()
                                .text_color(muted)
                                .with_animation(
                                    ("proxy-group-chevron", (gi << 1) | usize::from(group_open)),
                                    Animation::new(Duration::from_millis(160))
                                        .with_easing(ease_in_out),
                                    move |icon, delta| {
                                        let turn = if group_open {
                                            0.25 * delta
                                        } else {
                                            0.25 * (1.0 - delta)
                                        };
                                        icon.transform(Transformation::rotate(percentage(turn)))
                                    },
                                ),
                        )
                        .child(
                            Button::new(("proxy-test-group", gi))
                                .small()
                                .ghost()
                                .cursor_pointer()
                                .tooltip("测速")
                                .disabled(group.testing)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.test_group(gi, cx);
                                }))
                                .child(if group.testing {
                                    Icon::new(IconName::LoaderCircle)
                                        .small()
                                        .text_color(muted)
                                        .with_animation(
                                            ("proxy-group-spin", gi),
                                            Animation::new(Duration::from_millis(1200)).repeat(),
                                            |icon, delta| {
                                                icon.transform(Transformation::rotate(percentage(
                                                    delta,
                                                )))
                                            },
                                        )
                                        .into_any_element()
                                } else {
                                    Icon::new(IconName::Zap)
                                        .small()
                                        .text_color(muted)
                                        .into_any_element()
                                }),
                        ),
                );

            let mut section = v_flex().w_full().gap_3().child(header);
            if group.open {
                let mut node_items = Vec::with_capacity(group.nodes.len());
                for (ni, node) in group.nodes.iter().enumerate() {
                    let is_selected = node.name == group.now;
                    let delay_text = match node.latency_state {
                        LatencyState::Untested | LatencyState::Testing => None,
                        LatencyState::Success => Some(format!("{} ms", node.latency)),
                        LatencyState::Failed => Some("超时".to_string()),
                    };
                    let delay_color = match node.latency_state {
                        LatencyState::Success if node.latency < 200 => success,
                        LatencyState::Success if node.latency <= 500 => warning,
                        LatencyState::Failed | LatencyState::Success => danger,
                        _ => muted,
                    };
                    let delay_btn = match delay_text {
                        Some(label) => Button::new(("proxy-node-delay", (gi << 16) ^ ni))
                            .small()
                            .ghost()
                            .cursor_pointer()
                            .label(label)
                            .text_color(delay_color)
                            .tooltip("测速")
                            .disabled(node.latency_state == LatencyState::Testing),
                        None => Button::new(("proxy-node-delay", (gi << 16) ^ ni))
                            .small()
                            .ghost()
                            .cursor_pointer()
                            .tooltip("测速")
                            .disabled(node.latency_state == LatencyState::Testing)
                            .child(if node.latency_state == LatencyState::Testing {
                                Icon::new(IconName::LoaderCircle)
                                    .small()
                                    .text_color(muted)
                                    .with_animation(
                                        ("proxy-node-spin", (gi << 16) ^ ni),
                                        Animation::new(Duration::from_millis(1200)).repeat(),
                                        |icon, delta| {
                                            icon.transform(Transformation::rotate(percentage(
                                                delta,
                                            )))
                                        },
                                    )
                                    .into_any_element()
                            } else {
                                Icon::new(IconName::Zap)
                                    .small()
                                    .text_color(muted)
                                    .into_any_element()
                            }),
                    }
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.test_node(gi, ni, cx);
                    }));

                    let node_card = h_flex()
                        .id(("proxy-node", (gi << 16) ^ ni))
                        .relative()
                        .w_full()
                        .h(px(60.0))
                        .px_3()
                        .gap_2()
                        .items_center()
                        .rounded_md()
                        .border_1()
                        .border_color(if is_selected { primary } else { border })
                        .bg(if is_selected { selected_bg } else { card_bg })
                        .cursor_pointer()
                        .when(!is_selected, |el| el.hover(move |s| s.border_color(hover_border)))
                        .active(|s| s.top(px(1.0)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_node(gi, ni, cx);
                        }))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_0p5()
                                .child(overflow_text(
                                    ("proxy-node-name", (gi << 12) | ni),
                                    node.name.clone(),
                                    px(12.0),
                                    if is_selected { primary } else { fg },
                                    None,
                                ))
                                .child(overflow_text(
                                    ("proxy-node-type", (gi << 12) | ni),
                                    node.type_.clone(),
                                    px(12.0),
                                    muted,
                                    None,
                                )),
                        )
                        .child(delay_btn)
                        .into_any_element();
                    node_items.push(node_card);
                }
                section = section.child(
                    div()
                        .w_full()
                        .child(responsive_grid(node_items, avail_w, 200.0, 12.0))
                        .with_animation(
                            ("proxy-group-expand", gi),
                            Animation::new(Duration::from_millis(180)).with_easing(ease_in_out),
                            gpui_kit::Styled::opacity,
                        ),
                );
            }
            list = list.child(section);
        }

        if !error.is_empty() {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .p_6()
                .text_xs()
                .text_color(danger)
                .child(error)
                .into_any_element();
        }
        if !loading && groups.is_empty() {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .text_color(muted)
                .child("暂无代理组")
                .into_any_element();
        }

        v_flex().size_full().child(list).into_any_element()
    }
}
