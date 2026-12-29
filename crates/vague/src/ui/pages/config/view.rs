// 配置页视图：多选启用、排序、增删改、并发更新与悬浮操作栏。

use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Disableable as _, v_flex};
use gpui_kit::{
    Context, InteractiveElement as _, IntoElement, ParentElement as _, Render, Styled as _,
    Window, div, px,
};

use super::SharedConfigState;
use super::actions::{begin_operation, finish_operation_state};
use super::card::{
    CardLayoutProps, DeleteConfig, DraggedConfigCard, EditConfigContent, EditConfigInfo,
    UpdateConfig, clamp_drag_target, preview_entries, render_config_card,
};
use super::dialogs::{open_edit_content_dialog, open_edit_info_dialog, open_runtime_config_dialog};
use super::persistence::{
    combine_update_all_outcome, delete_entry_outcome, reorder_blocking,
    save_editable_content_blocking, save_entry_async, toggle_enabled_blocking, update_entry_async,
};
use super::probe::check_probe_target;
use super::snapshot::{display_name, sorted_entries};
use crate::config::app_config::{self as config, ConfigEntry};
use crate::consts::CONFIGS_DIR;
use crate::service::source::{self, UpdateTarget};
use crate::ui::bridge::{self, ToastKind};
use crate::ui::components::responsive_grid::{
    compute_column_count, content_available_width, responsive_grid,
};
use crate::ui::components::source_form_dialog::{
    SourceFormInitial, SourceFormPayload, open_source_form_dialog,
};
use crate::ui::pages::probe_sync::ProbeSyncSink;
use crate::ui::theme;

pub(crate) struct ConfigPageView {
    state: SharedConfigState,
    probe_sync: ProbeSyncSink,
    entries: Vec<ConfigEntry>,
    dragging_source: Option<usize>,
    dragging_target: Option<usize>,
}

struct ConfigOperationGuard(Option<SharedConfigState>);

impl ConfigOperationGuard {
    fn new(state: &SharedConfigState) -> Self {
        Self(Some(Arc::clone(state)))
    }

    fn finish(&mut self) {
        if let Some(state) = self.0.take() {
            finish_operation_state(&state);
        }
    }
}

impl Drop for ConfigOperationGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn reset_failed_op(mut guard: ConfigOperationGuard) {
    guard.finish();
    crate::log::warning(format_args!("配置页后台操作任务意外终止，已复位忙碌状态"));
    bridge::emit_toast("配置操作任务意外终止，请重试", ToastKind::Error);
}

impl ConfigPageView {
    pub(crate) fn new(state: SharedConfigState, probe_sync: ProbeSyncSink) -> Self {
        Self {
            state,
            probe_sync,
            entries: sorted_entries(&config::configs()),
            dragging_source: None,
            dragging_target: None,
        }
    }

    pub(super) fn entries(&self) -> &[ConfigEntry] {
        &self.entries
    }

    pub(super) fn is_dragging(&self) -> bool {
        self.dragging_source.is_some()
    }

    pub(super) fn update_drag_preview(&mut self, src: usize, tgt: usize, cx: &mut Context<Self>) {
        if self.dragging_source != Some(src) || self.dragging_target != Some(tgt) {
            self.dragging_source = Some(src);
            self.dragging_target = Some(tgt);
            cx.notify();
        }
    }

    pub(super) fn finish_drag_drop(
        &mut self,
        source_index: usize,
        path: String,
        slot_idx: usize,
        cx: &mut Context<Self>,
    ) {
        let target = clamp_drag_target(&self.entries, source_index, slot_idx);
        self.clear_drag();
        if target != source_index {
            self.reorder(path, target, cx);
        } else {
            cx.notify();
        }
    }

    fn clear_drag(&mut self) {
        self.dragging_source = None;
        self.dragging_target = None;
    }

    pub(crate) fn refresh(&mut self, cx: &mut Context<Self>) {
        self.entries = sorted_entries(&config::configs());
        cx.notify();
    }

    fn finish_with_probe_check(
        &mut self,
        result: Result<String, String>,
        core_changed: bool,
        mut guard: ConfigOperationGuard,
        cx: &mut Context<Self>,
    ) {
        let sink = self.probe_sync.clone();
        cx.spawn(async move |this, cx| {
            if core_changed {
                let (tx, rx) = tokio::sync::oneshot::channel();
                crate::runtime::spawn_task(async move {
                    let _ = tx.send(check_probe_target(&sink).await);
                });
                let _ = rx.await;
            }
            guard.finish();
            match result {
                Ok(msg) => bridge::emit_toast(msg, ToastKind::Success),
                Err(err) => bridge::emit_toast(err, ToastKind::Error),
            }
            let _ = this.update(cx, ConfigPageView::refresh);
        })
        .detach();
    }

    fn await_config_op<T: Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        rx: tokio::sync::oneshot::Receiver<T>,
        map_outcome: impl FnOnce(T) -> (Result<String, String>, bool) + 'static,
    ) {
        let guard = ConfigOperationGuard::new(&self.state);
        cx.spawn(async move |this, cx| {
            match rx.await {
                Ok(value) => {
                    let (result, core_changed) = map_outcome(value);
                    let _ = this.update(cx, |view, cx| {
                        view.finish_with_probe_check(result, core_changed, guard, cx);
                    });
                }
                Err(_) => {
                    reset_failed_op(guard);
                    let _ = this.update(cx, ConfigPageView::refresh);
                }
            }
        })
        .detach();
    }

    pub(super) fn toggle_enabled(&mut self, path: String, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(toggle_enabled_blocking(&root, &path));
        });
        self.await_config_op(cx, rx, |outcome| outcome);
    }

    fn reorder(&mut self, path: String, target: usize, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(reorder_blocking(&root, &path, target));
        });
        self.await_config_op(cx, rx, |outcome| outcome);
    }

    pub(super) fn submit_form(&mut self, payload: SourceFormPayload, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let outcome = save_entry_async(
                &root,
                &payload.editing_path,
                &payload.name,
                &payload.source_type,
                &payload.source_uri,
                &payload.content,
            )
            .await;
            let _ = tx.send(outcome);
        });
        self.await_config_op(cx, rx, |outcome| match outcome {
            Ok(changed) => (Ok("配置已保存".to_string()), changed),
            Err(err) => (Err(format!("保存配置失败：{err}")), false),
        });
    }

    fn update_one(&mut self, path: String, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let _ = tx.send(update_entry_async(&root, &path).await);
        });
        self.await_config_op(cx, rx, |(outcome, core_changed)| {
            let result = outcome
                .map(|()| "配置已更新".to_string())
                .map_err(|err| format!("更新配置失败：{err}"));
            (result, core_changed)
        });
    }

    fn update_all(&mut self, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_task(async move {
            let entries = sorted_entries(&config::configs());
            let mut targets = Vec::with_capacity(entries.len());
            let mut path_failures = Vec::new();
            for entry in entries {
                let name = display_name(&entry);
                match source::safe_internal_path(&root, CONFIGS_DIR, &entry.path) {
                    Ok(internal_path) => targets.push(UpdateTarget {
                        display_name: name,
                        source_type: entry.source_type,
                        source_uri: entry.source_uri,
                        internal_path,
                        enabled: entry.enabled,
                    }),
                    Err(error) => path_failures.push(format!("{name}：{error}")),
                }
            }
            let outcome = source::update_all_targets(root, targets).await;
            let _ = tx.send(combine_update_all_outcome(outcome, &path_failures));
        });
        self.await_config_op(cx, rx, |outcome| outcome);
    }

    fn delete_entry(&mut self, path: String, cx: &mut Context<Self>) {
        if !begin_operation(&self.state) {
            return;
        }
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(delete_entry_outcome(&root, &path));
        });
        self.await_config_op(cx, rx, |(result, _, core_changed)| (result, core_changed));
    }

    pub(super) fn save_edited_content(
        &mut self,
        path: String,
        content: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !begin_operation(&self.state) {
            return;
        }
        let guard = ConfigOperationGuard::new(&self.state);
        let root = bridge::lock_unpoisoned(&self.state).root.clone();
        let this = cx.entity().downgrade();
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::runtime::spawn_blocking(move || {
            let _ = tx.send(save_editable_content_blocking(&root, &path, &content));
        });
        window
            .spawn(cx, async move |cx| {
                match rx.await {
                    Ok((result, core_changed)) => {
                        let ok = result.is_ok();
                        let _ = cx.update(|window, cx| {
                            if ok {
                                window.close_dialog(cx);
                            }
                            let _ = this.update(cx, |view, cx| {
                                view.finish_with_probe_check(result, core_changed, guard, cx);
                            });
                        });
                    }
                    Err(_) => {
                        reset_failed_op(guard);
                        let _ = cx.update(|_, cx| {
                            let _ = this.update(cx, ConfigPageView::refresh);
                        });
                    }
                }
            })
            .detach();
    }
}

impl Render for ConfigPageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = bridge::lock_unpoisoned(&self.state).busy;
        let muted = theme::palette(cx).ink_subtle;
        let count = self.entries.len();
        let avail_w = content_available_width(window, 32.0);
        let cols = compute_column_count(avail_w, 240.0, 12.0);
        let card_width =
            ((avail_w - (cols.saturating_sub(1) as f32) * 12.0) / (cols as f32)).max(240.0);

        let display_order = match (self.dragging_source, self.dragging_target) {
            (Some(src), Some(tgt)) => preview_entries(&self.entries, src, tgt),
            _ => (0..count).collect(),
        };

        let entries_snapshot = self.entries.clone();
        let mut cards = Vec::with_capacity(count);
        for (slot_idx, &orig_idx) in display_order.iter().enumerate() {
            let Some(entry) = entries_snapshot.get(orig_idx) else {
                continue;
            };
            let is_dragging_source = self.dragging_source == Some(orig_idx);
            cards.push(render_config_card(
                entry,
                CardLayoutProps {
                    orig_idx,
                    slot_idx,
                    card_width,
                    busy,
                    is_dragging_source,
                },
                cx,
            ));
        }

        let body: gpui_kit::AnyElement = if count == 0 {
            div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .text_color(muted)
                .child("暂无配置")
                .into_any_element()
        } else {
            div()
                .size_full()
                .overflow_y_scrollbar()
                .p_4()
                .child(responsive_grid(cards, avail_w, 240.0, 12.0))
                .into_any_element()
        };

        let entity_for_add = cx.entity().clone();
        let fab_bar = v_flex()
            .absolute()
            .right_4()
            .bottom_4()
            .gap_2()
            .child(
                Button::new("cfg-runtime")
                    .primary()
                    .cursor_pointer()
                    .rounded_full()
                    .w(px(38.0))
                    .h(px(38.0))
                    .icon(IconName::FileText)
                    .tooltip("查看运行时配置")
                    .disabled(busy)
                    .on_click(cx.listener(|_, _, window, cx| {
                        open_runtime_config_dialog(window, cx);
                    })),
            )
            .child(
                Button::new("cfg-update-all")
                    .primary()
                    .cursor_pointer()
                    .rounded_full()
                    .w(px(38.0))
                    .h(px(38.0))
                    .icon(IconName::RefreshCw)
                    .tooltip("更新所有配置")
                    .disabled(busy || count == 0)
                    .on_click(cx.listener(|this, _, _, cx| this.update_all(cx))),
            )
            .child(
                Button::new("cfg-add")
                    .primary()
                    .cursor_pointer()
                    .rounded_full()
                    .w(px(38.0))
                    .h(px(38.0))
                    .icon(IconName::Plus)
                    .tooltip("新建配置")
                    .disabled(busy)
                    .on_click(move |_, window, cx| {
                        let entity = entity_for_add.clone();
                        open_source_form_dialog(
                            SourceFormInitial {
                                source_type: "http".to_string(),
                                ..SourceFormInitial::default()
                            },
                            move |payload, cx| {
                                entity.update(cx, |view, cx| {
                                    view.submit_form(payload, cx);
                                });
                            },
                            window,
                            cx,
                        );
                    }),
            );

        div()
            .id("config-page-root")
            .relative()
            .size_full()
            .on_action(cx.listener(|this, action: &EditConfigInfo, window, cx| {
                if let Some(entry) = this.entries.get(action.index).cloned() {
                    open_edit_info_dialog(&this.state, entry, window, cx);
                }
            }))
            .on_action(cx.listener(|this, action: &EditConfigContent, window, cx| {
                if let Some(entry) = this.entries.get(action.index).cloned() {
                    open_edit_content_dialog(&this.state, entry, window, cx);
                }
            }))
            .on_action(cx.listener(|this, action: &UpdateConfig, _, cx| {
                if let Some(entry) = this.entries.get(action.index) {
                    this.update_one(entry.path.clone(), cx);
                }
            }))
            .on_action(cx.listener(|this, action: &DeleteConfig, _, cx| {
                if let Some(entry) = this.entries.get(action.index) {
                    this.delete_entry(entry.path.clone(), cx);
                }
            }))
            .on_drop(cx.listener(|this, dragged: &DraggedConfigCard, _, cx| {
                if let Some(target) = this.dragging_target {
                    this.clear_drag();
                    if target != dragged.source_index {
                        this.reorder(dragged.path.clone(), target, cx);
                        return;
                    }
                } else {
                    this.clear_drag();
                }
                cx.notify();
            }))
            .on_mouse_up(
                gpui_kit::MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.dragging_source.is_some() {
                        this.clear_drag();
                        cx.notify();
                    }
                }),
            )
            .child(body)
            .child(fab_bar)
    }
}
