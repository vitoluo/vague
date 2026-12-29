use super::*;

#[test]
fn sort_rules_orders_by_index_ascending() {
    let entries = vec![
        RuleSnapshotEntry {
            index: 5,
            rule_type: "DOMAIN".to_string(),
            payload: "b.example".to_string(),
            outbound: "PROXY".to_string(),
            size: 0,
        },
        RuleSnapshotEntry {
            index: 1,
            rule_type: "DOMAIN".to_string(),
            payload: "a.example".to_string(),
            outbound: "DIRECT".to_string(),
            size: 0,
        },
    ];
    let sorted = sort_rules(entries);
    assert_eq!(sorted.first().map(|r| r.index), Some(1));
    assert_eq!(sorted.get(1).map(|r| r.index), Some(5));
}

#[test]
fn clear_runtime_resets_rules_and_advances_token() {
    let state = new_state();
    let core = CoreState {
        running: true,
        generation: 1,
        config_version: 1,
    };
    let token = begin_refresh(&state, core);
    clear_runtime(&state, core);
    let view = bridge::lock_unpoisoned(&state);
    assert!(view.rules.is_empty());
    assert!(!view.loading);
    assert!(view.refresh_token > token);
}
