// 规则页状态与虚拟化列表视图导出。

mod view;

use std::sync::{Arc, Mutex};

use vague_ipc::RuleSnapshotEntry;

use crate::event::CoreState;
use crate::ui::bridge;

pub(crate) use view::RulesPageView;

/// 规则页共享状态：规则切片以 `Arc<[RuleSnapshotEntry]>` 只读共享给虚拟化列表。
#[derive(Debug)]
pub(crate) struct RulesViewState {
    pub(crate) rules: Arc<[RuleSnapshotEntry]>,
    pub(crate) loading: bool,
    pub(crate) error: String,
    pub(crate) core_state: CoreState,
    next_token: u64,
    pub(crate) refresh_token: u64,
}

impl Default for RulesViewState {
    fn default() -> Self {
        Self {
            rules: Arc::from([]),
            loading: false,
            error: String::new(),
            core_state: CoreState::default(),
            next_token: 0,
            refresh_token: 0,
        }
    }
}

pub(crate) type SharedRulesState = Arc<Mutex<RulesViewState>>;

pub(crate) fn new_state() -> SharedRulesState {
    Arc::new(Mutex::new(RulesViewState::default()))
}

pub(crate) fn next_token(state: &mut RulesViewState) -> u64 {
    state.next_token = state.next_token.wrapping_add(1).max(1);
    state.next_token
}

pub(crate) fn sort_rules(mut rules: Vec<RuleSnapshotEntry>) -> Vec<RuleSnapshotEntry> {
    rules.sort_by_key(|rule| rule.index);
    rules
}

/// 清空核心运行期间的规则数据，并使未完成请求失效。
pub(crate) fn clear_runtime(state: &SharedRulesState, core_state: CoreState) {
    let mut view = bridge::lock_unpoisoned(state);
    view.rules = Arc::from([]);
    view.loading = false;
    view.error.clear();
    view.core_state = core_state;
    view.refresh_token = next_token(&mut view);
}

/// 开始一次规则刷新请求，返回去重 token。
pub(crate) fn begin_refresh(state: &SharedRulesState, core_state: CoreState) -> u64 {
    let mut view = bridge::lock_unpoisoned(state);
    view.core_state = core_state;
    let token = next_token(&mut view);
    view.refresh_token = token;
    view.error.clear();
    view.loading = true;
    token
}

/// 完成一次规则刷新请求，若 token 或核心修订已过期则忽略。
pub(crate) fn finish_refresh(
    state: &SharedRulesState,
    token: u64,
    core_state: CoreState,
    result: Result<Vec<RuleSnapshotEntry>, String>,
) -> bool {
    let mut view = bridge::lock_unpoisoned(state);
    if view.refresh_token != token || view.core_state != core_state || !core_state.is_current() {
        return false;
    }
    view.loading = false;
    match result {
        Ok(rules) => {
            view.rules = Arc::from(rules);
            view.error.clear();
        }
        Err(error) => {
            view.error = format!("加载规则数据失败：{error}");
        }
    }
    true
}

#[cfg(test)]
#[path = "rules_test.rs"]
mod tests;
