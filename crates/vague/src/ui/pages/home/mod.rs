// 主页模块：状态模型、核心操作与视图导出。

mod cards;
mod metrics;
mod view;

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::event::{CoreRevision, CoreState};

pub(crate) use view::HomePageView;

#[derive(Debug, Default)]
pub(crate) struct HomeStaticRefreshState {
    pub(crate) core_state: CoreState,
    pub(crate) loaded_revision: Option<CoreRevision>,
    pub(crate) loading_revision: Option<CoreRevision>,
    pub(crate) request_token: u64,
}

impl HomeStaticRefreshState {
    fn next_token(&mut self) -> u64 {
        self.request_token = self.request_token.wrapping_add(1).max(1);
        self.request_token
    }

    pub(crate) fn begin(&mut self, core_state: CoreState, force: bool) -> Option<u64> {
        let revision = core_state.revision();
        if self.core_state != core_state {
            self.core_state = core_state;
            self.loaded_revision = None;
            self.loading_revision = None;
        }
        if !core_state.running {
            self.loaded_revision = None;
            self.loading_revision = None;
            Some(self.next_token())
        } else if !force
            && (self.loaded_revision == Some(revision) || self.loading_revision == Some(revision))
        {
            None
        } else {
            let token = self.next_token();
            self.loading_revision = Some(revision);
            Some(token)
        }
    }

    pub(crate) fn finish(&mut self, token: u64, core_state: CoreState, success: bool) -> bool {
        let revision = core_state.revision();
        if self.request_token != token
            || self.core_state != core_state
            || self.loading_revision != Some(revision)
            || !core_state.is_current()
        {
            return false;
        }
        self.loading_revision = None;
        self.loaded_revision = success.then_some(revision);
        true
    }
}

static HOME_STATIC_STATE: OnceLock<Mutex<HomeStaticRefreshState>> = OnceLock::new();

pub(crate) fn home_static_state() -> &'static Mutex<HomeStaticRefreshState> {
    HOME_STATIC_STATE.get_or_init(|| Mutex::new(HomeStaticRefreshState::default()))
}

pub(crate) fn outbound_mode_label(mode: &str) -> &'static str {
    match mode {
        "rule" => "规则模式",
        "global" => "全局模式",
        "direct" => "直连模式",
        _ => "—",
    }
}

/// 运行时长格式化为 H:MM:SS。
pub(crate) fn format_uptime(duration: Duration) -> String {
    let total = duration.as_secs();
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    format!("{hours}:{minutes:02}:{seconds:02}")
}

#[cfg(test)]
#[path = "home_test.rs"]
mod tests;
