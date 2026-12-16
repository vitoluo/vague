use super::{clear_runtime, new_state, sort_rules, sync_rules_model};
use crate::TableRow;
use crate::event::CoreState;
use slint::{Model, ModelRc, SharedString, VecModel};
use std::rc::Rc;
use vague_core::routing::RuleSnapshotEntry;

fn table_row(id: &str, payload: &str) -> TableRow {
    TableRow {
        id: id.into(),
        cells: ModelRc::new(VecModel::from(vec![SharedString::from(payload)])),
        secondary_content: "".into(),
    }
}

#[test]
fn sorts_rules_by_index() {
    let build = |index: usize, payload: &str| RuleSnapshotEntry {
        index,
        rule_type: "DOMAIN".to_string(),
        payload: payload.to_string(),
        outbound: "DIRECT".to_string(),
        size: 0,
    };
    let rules = sort_rules(vec![build(2, "two"), build(0, "zero"), build(1, "one")]);
    assert_eq!(
        rules
            .into_iter()
            .map(|rule| rule.payload)
            .collect::<Vec<_>>(),
        vec!["zero".to_string(), "one".to_string(), "two".to_string()]
    );
}

#[test]
fn clear_runtime_removes_rules_and_invalidates_refresh() {
    let state = new_state();
    let previous_token = {
        let mut view = state.lock().unwrap();
        view.rules.push(RuleSnapshotEntry {
            index: 0,
            rule_type: "DOMAIN".to_string(),
            payload: "example.com".to_string(),
            outbound: "DIRECT".to_string(),
            size: 1,
        });
        view.loading = true;
        view.error = "旧错误".to_string();
        view.refresh_token
    };

    clear_runtime(
        &state,
        CoreState {
            running: false,
            generation: 2,
            config_version: 0,
        },
    );

    let view = state.lock().unwrap();
    assert!(view.rules.is_empty());
    assert!(!view.loading);
    assert!(view.error.is_empty());
    assert_ne!(view.refresh_token, previous_token);
}

#[test]
fn maps_rule_snapshot_entry_to_three_table_columns() {
    let state = new_state();
    {
        let mut view = state.lock().unwrap();
        view.rules.push(RuleSnapshotEntry {
            index: 3,
            rule_type: "RULE-SET".to_string(),
            payload: "DirectSet".to_string(),
            outbound: "DIRECT".to_string(),
            size: 12,
        });
    }
    let rows = state.lock().unwrap().to_slint_rules();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, SharedString::from("rule-3"));
    assert_eq!(
        rows[0].cells.row_data(0),
        Some(SharedString::from("DirectSet"))
    );
    assert_eq!(
        rows[0].cells.row_data(1),
        Some(SharedString::from("RULE-SET"))
    );
    assert_eq!(
        rows[0].cells.row_data(2),
        Some(SharedString::from("DIRECT"))
    );
}

#[test]
fn stable_rule_model_reuses_top_level_and_cell_models() {
    let cells = Rc::new(VecModel::from(vec![SharedString::from("旧规则")]));
    let rows = Rc::new(VecModel::from(vec![TableRow {
        id: "rule-0".into(),
        cells: ModelRc::from(cells.clone()),
        secondary_content: "".into(),
    }]));
    let identity = ModelRc::from(rows.clone());

    sync_rules_model(
        &rows,
        vec![table_row("rule-0", "新规则"), table_row("rule-1", "第二条")],
    );

    assert_eq!(identity, ModelRc::from(rows.clone()));
    assert_eq!(rows.row_count(), 2);
    assert_eq!(
        rows.row_data(0).unwrap().cells,
        ModelRc::from(cells.clone())
    );
    assert_eq!(cells.row_data(0), Some(SharedString::from("新规则")));
}
