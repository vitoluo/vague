// 侧栏底部实时网速面板：使用官方 AreaChart 绘制上传/下载面积及折线。

use std::sync::{Arc, OnceLock};

use gpui_kit::component::chart::AreaChart;
use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::{
    Context, Hsla, IntoElement, ParentElement as _, Render, SharedString, Styled as _, Window, div,
    px,
};
use tokio::sync::{Notify, watch};

use super::bridge;
use super::speed_stats_state::{SpeedSessionState, SpeedSnapshot, accepts_traffic};
use crate::service::{self as business, TrackerEvent};

const CHART_HEIGHT: f32 = 56.0;
const DOT_SIZE: f32 = 8.0;

static WINDOW_SHOWN_NOTIFY: OnceLock<Notify> = OnceLock::new();

fn window_shown_notify() -> &'static Notify {
    WINDOW_SHOWN_NOTIFY.get_or_init(Notify::new)
}

/// 主窗口从托盘重新显示时触发一次图表补绘，避免隐藏期间跳过的绘制停留在旧画面。
pub(crate) fn on_window_shown() {
    window_shown_notify().notify_one();
}

/// 进程级网速订阅源，在主窗口销毁期间持续采样并在重建时立即呈现历史曲线。
#[derive(Clone)]
pub(crate) struct SpeedStatsFeed {
    rx: watch::Receiver<Arc<SpeedSnapshot>>,
}

impl SpeedStatsFeed {
    pub(crate) fn start() -> Self {
        let (tx, rx) = watch::channel(Arc::new(SpeedSnapshot::default()));
        let mut tracker_rx = business::subscribe_tracker_events();
        let shown_notify = window_shown_notify();
        let mut core_state = crate::event::subscribe_core_state();
        let initial_core_state = *core_state.borrow_and_update();

        crate::runtime::spawn_task(async move {
            let mut current_core_state = initial_core_state;
            let mut session = SpeedSessionState::new();
            let sync_core = |next: crate::event::CoreState,
                             current: &mut crate::event::CoreState,
                             session: &mut SpeedSessionState| {
                if next == *current {
                    return;
                }
                let lifecycle_changed = !next.same_lifecycle(*current);
                *current = next;
                if lifecycle_changed {
                    session.on_core_lifecycle_change();
                    let _ = tx.send(Arc::new(SpeedSnapshot::default()));
                }
            };
            loop {
                tokio::select! {
                    biased;
                    result = core_state.changed() => {
                        if result.is_err() {
                            return;
                        }
                        sync_core(*core_state.borrow_and_update(), &mut current_core_state, &mut session);
                    }
                    _ = shown_notify.notified() => {
                        if bridge::is_main_window_visible() {
                            let _ = tx.send(Arc::new(session.snapshot()));
                        }
                    }
                    result = tracker_rx.recv() => {
                        let event = match result {
                            Ok(event) => event,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                crate::log::error(format_args!("网速统计跳过 {skipped} 条过期消息"));
                                continue;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                        };
                        sync_core(*core_state.borrow(), &mut current_core_state, &mut session);
                        match event.as_ref() {
                            TrackerEvent::SessionEnded { helper_session_id } => {
                                if session.on_session_ended(*helper_session_id) {
                                    let _ = tx.send(Arc::new(SpeedSnapshot::default()));
                                }
                            }
                            TrackerEvent::Snapshot {
                                helper_session_id,
                                core_state: event_core_state,
                                snapshot,
                            } => {
                                if !accepts_traffic(current_core_state, *event_core_state) {
                                    continue;
                                }
                                if !session.on_snapshot(*helper_session_id, snapshot.summary) {
                                    continue;
                                }
                                if !bridge::is_main_window_visible() {
                                    continue;
                                }
                                let _ = tx.send(Arc::new(session.snapshot()));
                            }
                        }
                    }
                }
            }
        });
        Self { rx }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<SpeedSnapshot>> {
        self.rx.clone()
    }
}

/// 侧栏左下角 120px 实时速率视图。
pub(crate) struct SpeedStatsView {
    snapshot: Arc<SpeedSnapshot>,
}

impl SpeedStatsView {
    pub(crate) fn new(mut rx: watch::Receiver<Arc<SpeedSnapshot>>, cx: &mut Context<Self>) -> Self {
        let initial = Arc::clone(&rx.borrow_and_update());
        cx.spawn(async move |this, cx| {
            while rx.changed().await.is_ok() {
                let next = Arc::clone(&rx.borrow_and_update());
                let updated = this.update(cx, |view, cx| {
                    view.snapshot = next;
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();
        Self { snapshot: initial }
    }
}

#[derive(Clone)]
struct SpeedPoint {
    idx: SharedString,
    up: f64,
    down: f64,
}

fn legend_item(label: &'static str, color: Hsla, text_color: Hsla) -> impl IntoElement {
    h_flex()
        .gap_1()
        .items_center()
        .child(div().w(px(DOT_SIZE)).h(px(DOT_SIZE)).rounded_full().bg(color))
        .child(div().text_size(px(10.0)).text_color(text_color).child(label))
}

impl Render for SpeedStatsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let ink = theme.foreground;
        let muted = theme.muted_foreground;
        let down_stroke = theme.green;
        let down_fill = down_stroke.opacity(0.12);
        let up_stroke = theme.blue;
        let up_fill = up_stroke.opacity(0.12);
        let safe_peak = f64::from(self.snapshot.peak);
        let len = self.snapshot.down.len().max(self.snapshot.up.len());
        let points: Vec<SpeedPoint> = (0..len)
            .map(|i| SpeedPoint {
                idx: SharedString::from(i.to_string()),
                up: f64::from(self.snapshot.up.get(i).copied().unwrap_or(0.0)),
                down: f64::from(self.snapshot.down.get(i).copied().unwrap_or(0.0)),
            })
            .collect();

        let chart = div().w_full().h(px(CHART_HEIGHT)).child(
            AreaChart::new(points)
                .id("sidebar-speed-chart")
                .x(|d| d.idx.clone())
                .y(|d| d.down)
                .stroke(down_stroke)
                .fill(down_fill)
                .name("下载")
                .y(|d| d.up)
                .stroke(up_stroke)
                .fill(up_fill)
                .name("上传")
                .linear()
                .x_axis(false)
                .y_axis(false)
                .grid(false)
                .y_domain(0.0, safe_peak)
                .interactive(false)
                .appear(false),
        );

        v_flex()
            .w_full()
            .h(px(120.0))
            .gap_1()
            .px_2()
            .py_1()
            .child(chart)
            .child(
                h_flex()
                    .justify_between()
                    .child(legend_item("上传", up_stroke, ink))
                    .child(legend_item("下载", down_stroke, ink)),
            )
            .child(
                h_flex()
                    .justify_between()
                    .text_size(px(14.0))
                    .text_color(ink)
                    .child(self.snapshot.up_rate.clone())
                    .child(self.snapshot.down_rate.clone()),
            )
            .child(
                h_flex()
                    .justify_between()
                    .text_size(px(10.0))
                    .text_color(muted)
                    .child(self.snapshot.up_total.clone())
                    .child(self.snapshot.down_total.clone()),
            )
    }
}
