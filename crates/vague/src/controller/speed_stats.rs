// 网速统计控制器。
//
// 订阅核心追踪器实时流量事件，维护定长环形缓冲，
// 计算纵向缩放峰值，生成 SVG path 命令串（viewbox 坐标系），
// 并格式化实时速率 / 累计流量文本，经事件循环写入 SpeedModel 全局。
//
// 组件与全局定义见 ui/speed-stats.slint。
//
// 注意：当前 Slint API 无内置 Canvas 元素，故改用 Path + viewbox 方案。

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};

use crate::MainWindow;
use crate::SpeedModel;
use crate::controller::common::business::{self, TrackerEvent};
use crate::controller::common::ui::{self, format_bytes, format_rate};
use crate::event::CoreState;
use vague_core::tracker::TrafficSummary;

/// 环形缓冲上限（约 60 秒的采样）。
const MAX_POINTS: usize = 60;
/// 图表逻辑尺寸，须与 ui/speed-stats.slint 中的 CHART_W / CHART_H 一致。
const CHART_W: f32 = 176.0;
const CHART_H: f32 = 56.0;

static WINDOW_SHOWN_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn window_shown_notify() -> &'static tokio::sync::Notify {
    WINDOW_SHOWN_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// 主窗口从托盘重新显示时触发一次图表补绘，避免隐藏期间跳过的绘制停留在旧画面。
pub(crate) fn on_window_shown() {
    window_shown_notify().notify_one();
}

/// 维护网速采样曲线与单调会话下界水位，拦截旧会话迟到快照。
struct SpeedSessionState {
    active_helper_session: Option<u64>,
    min_helper_session_id: u64,
    up: VecDeque<f32>,
    down: VecDeque<f32>,
    last_snapshot: (u64, u64, u64, u64),
}

impl SpeedSessionState {
    fn new(initial: VecDeque<f32>) -> Self {
        Self {
            active_helper_session: None,
            min_helper_session_id: 0,
            up: initial,
            down: zero_samples(),
            last_snapshot: (0, 0, 0, 0),
        }
    }

    fn on_core_lifecycle_change(&mut self) {
        self.active_helper_session = None;
        reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
    }

    fn on_session_ended(&mut self, helper_session_id: u64) -> bool {
        self.min_helper_session_id = self
            .min_helper_session_id
            .max(helper_session_id.saturating_add(1));
        if self.active_helper_session == Some(helper_session_id) {
            self.active_helper_session = None;
            reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
            return true;
        }
        false
    }

    fn on_snapshot(&mut self, helper_session_id: u64, summary: TrafficSummary) -> bool {
        if helper_session_id < self.min_helper_session_id {
            return false;
        }
        if self
            .active_helper_session
            .is_some_and(|prev| prev != helper_session_id)
        {
            reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
        }
        self.min_helper_session_id = self.min_helper_session_id.max(helper_session_id);
        self.active_helper_session = Some(helper_session_id);

        push_sample(&mut self.up, summary.upload_rate as f32);
        push_sample(&mut self.down, summary.download_rate as f32);
        self.last_snapshot = (
            summary.upload_rate,
            summary.download_rate,
            summary.total_upload,
            summary.total_download,
        );
        true
    }
}

/// 启动网速统计后台任务。必须在 MainWindow 创建之后调用。
pub fn start(window: &MainWindow) {
    // 取得 SpeedModel 全局的弱引用，便于在事件循环闭包中安全取用。
    let speed_model = <SpeedModel<'_> as slint::Global<'_, MainWindow>>::get(window);
    let speed: slint::Weak<SpeedModel<'static>> =
        <SpeedModel<'_> as slint::Global<'_, MainWindow>>::as_weak(&speed_model);

    // 首帧先铺满 60 个零值点，避免组件初始阶段没有曲线路径。
    let initial = zero_samples();
    let (down_area, down_line) = build_paths(&initial, 1.0);
    let (up_area, up_line) = build_paths(&initial, 1.0);
    speed_model.set_down_area_cmd(down_area.into());
    speed_model.set_down_line_cmd(down_line.into());
    speed_model.set_up_area_cmd(up_area.into());
    speed_model.set_up_line_cmd(up_line.into());

    let mut rx = business::subscribe_tracker_events();
    let shown_notify = window_shown_notify();
    let mut core_state = crate::event::subscribe_core_state();
    let initial_core_state = *core_state.borrow_and_update();
    let shared_core_state: Arc<Mutex<CoreState>> = Arc::new(Mutex::new(initial_core_state));

    crate::runtime::spawn_task(async move {
        let mut current_core_state = initial_core_state;
        let mut session = SpeedSessionState::new(initial);

        loop {
            tokio::select! {
                biased;
                result = core_state.changed() => {
                    if result.is_err() {
                        return;
                    }
                    let next = *core_state.borrow_and_update();
                    if next == current_core_state {
                        continue;
                    }
                    let lifecycle_changed = !next.same_lifecycle(current_core_state);
                    current_core_state = next;
                    *ui::lock_unpoisoned(&shared_core_state) = next;
                    if lifecycle_changed {
                        session.on_core_lifecycle_change();
                        reset_speed_ui(&speed, next);
                    }
                }
                _ = shown_notify.notified() => {
                    if current_core_state.running
                        && current_core_state.is_current()
                        && ui::is_main_window_visible()
                        && !push_speed_ui(
                            &speed,
                            &shared_core_state,
                            current_core_state,
                            &session.up,
                            &session.down,
                            session.last_snapshot,
                        )
                    {
                        return;
                    }
                }
                result = rx.recv() => {
                    let event = match result {
                        Ok(event) => event,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            crate::log::error(format_args!("网速统计跳过 {skipped} 条过期消息"));
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    };

                    let latest_core_state = *core_state.borrow();
                    if latest_core_state != current_core_state {
                        let lifecycle_changed = !latest_core_state.same_lifecycle(current_core_state);
                        current_core_state = latest_core_state;
                        *ui::lock_unpoisoned(&shared_core_state) = latest_core_state;
                        if lifecycle_changed {
                            session.on_core_lifecycle_change();
                            reset_speed_ui(&speed, latest_core_state);
                        }
                    }

                    match event {
                        TrackerEvent::SessionEnded { helper_session_id } => {
                            if session.on_session_ended(helper_session_id) {
                                reset_speed_ui(&speed, current_core_state);
                            }
                        }
                        TrackerEvent::Snapshot {
                            helper_session_id,
                            core_state: event_core_state,
                            snapshot,
                        } => {
                            if !accepts_traffic(current_core_state, event_core_state) {
                                continue;
                            }
                            if !session.on_snapshot(helper_session_id, snapshot.summary) {
                                continue;
                            }

                            if !ui::is_main_window_visible() {
                                continue;
                            }

                            if !push_speed_ui(
                                &speed,
                                &shared_core_state,
                                current_core_state,
                                &session.up,
                                &session.down,
                                session.last_snapshot,
                            ) {
                                return;
                            }
                        }
                    }
                }
            }
        }
    });
}

fn reset_samples(
    up: &mut VecDeque<f32>,
    down: &mut VecDeque<f32>,
    last_snapshot: &mut (u64, u64, u64, u64),
) {
    *up = zero_samples();
    *down = zero_samples();
    *last_snapshot = (0, 0, 0, 0);
}

fn push_speed_ui(
    speed: &slint::Weak<SpeedModel<'static>>,
    shared_core_state: &Arc<Mutex<CoreState>>,
    core_state: CoreState,
    up: &VecDeque<f32>,
    down: &VecDeque<f32>,
    (up_bytes, down_bytes, up_total_bytes, down_total_bytes): (u64, u64, u64, u64),
) -> bool {
    let (down_area, down_line, up_area, up_line, up_rate, down_rate, up_total, down_total) =
        format_speed_snapshot(
            up,
            down,
            (up_bytes, down_bytes, up_total_bytes, down_total_bytes),
        );

    let weak = speed.clone();
    let shared_core_state = Arc::clone(shared_core_state);
    if let Err(error) = slint::invoke_from_event_loop(move || {
        let state = ui::lock_unpoisoned(&shared_core_state);
        if !state.running
            || state.generation != core_state.generation
            || state.config_version != core_state.config_version
            || !core_state.is_current()
        {
            return;
        }
        drop(state);
        if let Some(speed) = weak.upgrade() {
            speed.set_down_area_cmd(down_area.into());
            speed.set_down_line_cmd(down_line.into());
            speed.set_up_area_cmd(up_area.into());
            speed.set_up_line_cmd(up_line.into());
            speed.set_up_rate(up_rate.into());
            speed.set_down_rate(down_rate.into());
            speed.set_up_total(up_total.into());
            speed.set_down_total(down_total.into());
        }
    }) {
        crate::log::error(format_args!("网速统计 UI 回调失败：{error}"));
        return false;
    }
    true
}

fn format_speed_snapshot(
    up: &VecDeque<f32>,
    down: &VecDeque<f32>,
    (up_bytes, down_bytes, up_total_bytes, down_total_bytes): (u64, u64, u64, u64),
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
) {
    let peak = up
        .iter()
        .chain(down.iter())
        .copied()
        .fold(0.0f32, f32::max)
        .max(1.0);
    let (down_area, down_line) = build_paths(down, peak);
    let (up_area, up_line) = build_paths(up, peak);

    let up_rate = format_rate(up_bytes as f64);
    let down_rate = format_rate(down_bytes as f64);
    let up_total = format_bytes(up_total_bytes);
    let down_total = format_bytes(down_total_bytes);
    (
        down_area, down_line, up_area, up_line, up_rate, down_rate, up_total, down_total,
    )
}

fn reset_speed_ui(speed: &slint::Weak<SpeedModel<'static>>, core_state: CoreState) {
    let initial = zero_samples();
    let (down_area, down_line) = build_paths(&initial, 1.0);
    let (up_area, up_line) = build_paths(&initial, 1.0);
    let weak = speed.clone();
    if let Err(error) = slint::invoke_from_event_loop(move || {
        if !core_state.is_current() {
            return;
        }
        if let Some(speed) = weak.upgrade() {
            speed.set_down_area_cmd(down_area.into());
            speed.set_down_line_cmd(down_line.into());
            speed.set_up_area_cmd(up_area.into());
            speed.set_up_line_cmd(up_line.into());
            speed.set_up_rate("0 B/s".into());
            speed.set_down_rate("0 B/s".into());
            speed.set_up_total("0 B".into());
            speed.set_down_total("0 B".into());
        }
    }) {
        crate::log::error(format_args!("重置网速统计 UI 失败：{error}"));
    }
}

fn accepts_traffic(current: CoreState, event_state: CoreState) -> bool {
    current.running && current.revision() == event_state.revision() && current.is_current()
}

fn zero_samples() -> VecDeque<f32> {
    VecDeque::from(vec![0.0; MAX_POINTS])
}

fn push_sample(samples: &mut VecDeque<f32>, value: f32) {
    samples.push_back(value);
    samples.pop_front();
}

/// 根据采样序列生成 (面积 path, 描边 path) 两个 SVG 命令串（直连折线，不做平滑插值）。
/// 坐标位于 viewbox 空间 0..CHART_W × 0..CHART_H。
fn build_paths(vals: &VecDeque<f32>, peak: f32) -> (String, String) {
    let n = vals.len();
    if n == 0 {
        return (String::new(), String::new());
    }

    let peak = if peak.is_finite() { peak.max(1.0) } else { 1.0 };
    let scale = (CHART_H - 4.0) / peak;
    let point_y = |value: f32| {
        let clamped = if value.is_finite() {
            value.clamp(0.0, peak)
        } else {
            0.0
        };
        (CHART_H - 2.0 - clamped * scale).clamp(0.0, CHART_H)
    };

    let first_y = point_y(vals[0]);
    let estimated = n * 18 + 32;
    let mut area = String::with_capacity(estimated);
    let mut line = String::with_capacity(estimated);
    let _ = write!(area, "M 0.00 {CHART_H:.2} L 0.00 {first_y:.2} ");
    let _ = write!(line, "M 0.00 {first_y:.2} ");

    if n > 1 {
        let step = CHART_W / (n - 1) as f32;
        let mut segment = String::with_capacity(24);
        for (index, &value) in vals.iter().enumerate().skip(1) {
            segment.clear();
            let _ = write!(
                segment,
                "L {:.2} {:.2} ",
                index as f32 * step,
                point_y(value)
            );
            line.push_str(&segment);
            area.push_str(&segment);
        }
    }
    let _ = write!(area, "L {CHART_W:.2} {CHART_H:.2} Z");

    (area, line)
}

#[cfg(test)]
#[path = "speed_stats_test.rs"]
mod tests;
