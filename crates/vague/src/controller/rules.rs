// 规则页数据获取、排序和 UI 状态更新。

use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};
use vague_core::routing::RuleSnapshotEntry;

use crate::controller::common::{business, ui};
use crate::event::CoreState;
use crate::{MainWindow, TableRow};

#[derive(Debug, Default)]
pub struct RulesViewState {
    rules: Vec<RuleSnapshotEntry>,
    loading: bool,
    error: String,
    core_state: CoreState,
    next_token: u64,
    refresh_token: u64,
    data_revision: u64,
    rendered_revision: Option<u64>,
}

pub type SharedRulesState = Arc<Mutex<RulesViewState>>;

pub fn new_state() -> SharedRulesState {
    Arc::new(Mutex::new(RulesViewState::default()))
}

/// 切入规则页时读取当前核心状态：未运行时清空并同步 UI，运行中按需向核心拉取最新规则列表。
pub fn on_enter(window: &MainWindow, state: &SharedRulesState) {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        clear_runtime(state, core_state);
        sync_ui(window, state);
        return;
    }
    let state_changed = ui::lock_unpoisoned(state).core_state != core_state;
    if state_changed {
        clear_runtime(state, core_state);
    }
    sync_ui(window, state);
    refresh_async(window.as_weak(), Arc::clone(state), core_state);
}

fn mark_dirty(state: &mut RulesViewState) {
    state.data_revision = state.data_revision.wrapping_add(1).max(1);
}

/// 清空核心运行期间的规则数据，并使未完成请求失效。
pub fn clear_runtime(state: &SharedRulesState, core_state: CoreState) {
    let mut view = ui::lock_unpoisoned(state);
    view.rules.clear();
    view.loading = false;
    view.error.clear();
    view.core_state = core_state;
    view.refresh_token = next_token(&mut view);
    mark_dirty(&mut view);
}

fn next_token(state: &mut RulesViewState) -> u64 {
    state.next_token = state.next_token.wrapping_add(1).max(1);
    state.next_token
}

fn sort_rules(mut rules: Vec<RuleSnapshotEntry>) -> Vec<RuleSnapshotEntry> {
    rules.sort_by_key(|rule| rule.index);
    rules
}

impl RulesViewState {
    fn to_slint_rules(&self) -> Vec<TableRow> {
        self.rules
            .iter()
            .map(|rule| TableRow {
                id: format!("rule-{}", rule.index).into(),
                cells: ModelRc::new(VecModel::from(vec![
                    rule.payload.clone().into(),
                    rule.rule_type.clone().into(),
                    rule.outbound.clone().into(),
                ])),
                secondary_content: "".into(),
            })
            .collect()
    }
}

fn set_ui_model(window: &MainWindow, state: &RulesViewState) {
    if !state.core_state.is_current() {
        return;
    }
    let model = window.global::<crate::RulesModel>();
    let rules = state.to_slint_rules();
    let current = model.get_rules();
    if let Some(rules_model) = current.as_any().downcast_ref::<VecModel<TableRow>>() {
        sync_rules_model(rules_model, rules);
    } else {
        model.set_rules(ModelRc::new(VecModel::from(rules)));
    }
    set_ui_state(window, state);
}

fn set_ui_state(window: &MainWindow, state: &RulesViewState) {
    if !state.core_state.is_current() {
        return;
    }
    let model = window.global::<crate::RulesModel>();
    model.set_loading(state.loading);
    model.set_error(state.error.clone().into());
}

fn sync_rules_model(model: &VecModel<TableRow>, rules: Vec<TableRow>) {
    let target_len = rules.len();
    let common = model.row_count().min(target_len);
    let mut iter = rules.into_iter();
    for (index, mut next) in (0..common).zip(iter.by_ref()) {
        if let Some(current) = model.row_data(index) {
            if let (Some(current_cells), Some(next_cells)) = (
                current
                    .cells
                    .as_any()
                    .downcast_ref::<VecModel<slint::SharedString>>(),
                next.cells
                    .as_any()
                    .downcast_ref::<VecModel<slint::SharedString>>(),
            ) {
                let values = (0..next_cells.row_count())
                    .filter_map(|cell| next_cells.row_data(cell))
                    .collect();
                ui::sync_vec_model_in_place(current_cells, values);
                next.cells = current.cells.clone();
            }
            if current.id == next.id && current.secondary_content == next.secondary_content {
                continue;
            }
        }
        model.set_row_data(index, next);
    }
    while model.row_count() > target_len {
        model.remove(model.row_count() - 1);
    }
    for rule in iter {
        model.push(rule);
    }
}

pub fn sync_ui(window: &MainWindow, state: &SharedRulesState) {
    let mut view = ui::lock_unpoisoned(state);
    if !view.core_state.is_current() || view.rendered_revision == Some(view.data_revision) {
        return;
    }
    set_ui_model(window, &view);
    view.rendered_revision = Some(view.data_revision);
}

pub fn refresh_async(weak: Weak<MainWindow>, state: SharedRulesState, core_state: CoreState) {
    if !core_state.is_current() {
        return;
    }
    if !core_state.running {
        ui::invoke_ui(&weak, "规则页 UI 回调失败", move |window| {
            if !core_state.is_current() {
                return;
            }
            let mut view = ui::lock_unpoisoned(&state);
            if view.core_state == core_state {
                set_ui_model(&window, &view);
                view.rendered_revision = Some(view.data_revision);
            }
        });
        return;
    }

    let token = {
        let mut view = ui::lock_unpoisoned(&state);
        view.core_state = core_state;
        let token = next_token(&mut view);
        view.refresh_token = token;
        view.error.clear();
        view.loading = true;
        mark_dirty(&mut view);
        if let Some(window) = weak.upgrade() {
            set_ui_state(&window, &view);
        }
        token
    };

    let worker_state = Arc::clone(&state);
    crate::runtime::spawn_task(async move {
        let result = business::get_rules().await.map(sort_rules);
        if let Err(error) = &result {
            crate::log::error(format_args!("加载规则数据失败：{error}"));
        }
        ui::invoke_ui(&weak, "规则页 UI 回调失败", move |window| {
            let mut view = ui::lock_unpoisoned(&worker_state);
            if view.refresh_token != token
                || view.core_state != core_state
                || !core_state.is_current()
            {
                return;
            }
            match result {
                Ok(rules) => {
                    view.rules = rules;
                    view.error.clear();
                    view.loading = false;
                    mark_dirty(&mut view);
                    set_ui_model(&window, &view);
                    view.rendered_revision = Some(view.data_revision);
                }
                Err(error) => {
                    view.error = format!("加载规则数据失败：{error}");
                    view.loading = false;
                    mark_dirty(&mut view);
                    set_ui_state(&window, &view);
                }
            }
        });
    });
}

#[cfg(test)]
#[path = "rules_test.rs"]
mod tests;
