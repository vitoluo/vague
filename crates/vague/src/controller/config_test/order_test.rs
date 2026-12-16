use super::super::{
    config_rows, display_name, enabled_order_changed, next_sort, remove_and_normalize,
    reorder_snapshot, sorted_entries, toggle_snapshot,
};
use super::entry;

#[test]
fn shows_configs_stably_by_ascending_sort() {
    let entries = vec![entry("first", 2), entry("second", 1), entry("third", 1)];
    let sorted = sorted_entries(&entries);
    assert_eq!(sorted[0].path, "second");
    assert_eq!(sorted[1].path, "third");
    assert_eq!(sorted[2].path, "first");
    assert_eq!(display_name(&sorted[0]), "second");
    assert_eq!(config_rows(&entries)[0].sort, 1);
}

#[test]
fn shows_enabled_configs_before_disabled_configs() {
    let disabled = entry("disabled", 0);
    let mut enabled = entry("enabled", 9);
    enabled.enabled = true;
    let mut same_sort = entry("same-sort", 9);
    same_sort.enabled = true;

    let sorted = sorted_entries(&[disabled, enabled, same_sort]);
    assert_eq!(sorted[0].path, "enabled");
    assert_eq!(sorted[1].path, "same-sort");
    assert_eq!(sorted[2].path, "disabled");

    let mut other = entry("other", 0);
    other.enabled = true;
    let candidate = entry("candidate", 9);
    let (toggled, _) = toggle_snapshot(&[candidate, other], "candidate").unwrap();
    assert_eq!(toggled[0].path, "other");
    assert_eq!(toggled[1].path, "candidate");
    assert_eq!(toggled[0].sort, 0);
    assert_eq!(toggled[1].sort, 1);
}

#[test]
fn toggling_one_config_does_not_affect_others() {
    let mut first = entry("first", 0);
    first.enabled = true;
    let second = entry("second", 1);
    let (updated, enabled) = toggle_snapshot(&[first, second], "second").unwrap();
    assert!(enabled);
    assert!(updated[0].enabled);
    assert!(updated[1].enabled);
}

#[test]
fn normalizes_sort_after_reordering() {
    let entries = vec![entry("first", 9), entry("second", 9), entry("third", 2)];
    let reordered = reorder_snapshot(&entries, "first", 2).unwrap().unwrap();
    assert_eq!(
        reordered
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        vec!["third", "second", "first"]
    );
    assert_eq!(
        reordered.iter().map(|entry| entry.sort).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
}

#[test]
fn disabled_reordering_updates_distinct_sorts_without_changing_enabled_order() {
    let mut enabled = entry("enabled", 0);
    enabled.enabled = true;
    let entries = vec![enabled, entry("disabled-a", 1), entry("disabled-b", 2)];
    let reordered = reorder_snapshot(&entries, "disabled-a", 2)
        .unwrap()
        .unwrap();
    assert_eq!(
        reordered
            .iter()
            .map(|entry| (entry.path.as_str(), entry.sort))
            .collect::<Vec<_>>(),
        vec![("enabled", 0), ("disabled-b", 1), ("disabled-a", 2)]
    );
    assert!(!enabled_order_changed(&entries, &reordered));

    let moved_back = reorder_snapshot(&reordered, "disabled-a", 1)
        .unwrap()
        .unwrap();
    assert_eq!(
        moved_back
            .iter()
            .map(|entry| (entry.path.as_str(), entry.sort))
            .collect::<Vec<_>>(),
        vec![("enabled", 0), ("disabled-a", 1), ("disabled-b", 2)]
    );
    assert!(!enabled_order_changed(&reordered, &moved_back));
}

#[test]
fn enabled_reordering_updates_distinct_sorts_forward_and_backward() {
    let mut first = entry("first", 0);
    first.enabled = true;
    let mut second = entry("second", 1);
    second.enabled = true;
    let mut third = entry("third", 2);
    third.enabled = true;
    let entries = vec![first, second, third, entry("disabled", 3)];

    let moved_forward = reorder_snapshot(&entries, "first", 2).unwrap().unwrap();
    assert_eq!(
        moved_forward
            .iter()
            .map(|entry| (entry.path.as_str(), entry.sort))
            .collect::<Vec<_>>(),
        vec![("second", 0), ("third", 1), ("first", 2), ("disabled", 3)]
    );
    assert!(enabled_order_changed(&entries, &moved_forward));

    let moved_backward = reorder_snapshot(&moved_forward, "first", 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        moved_backward
            .iter()
            .map(|entry| (entry.path.as_str(), entry.sort))
            .collect::<Vec<_>>(),
        vec![("first", 0), ("second", 1), ("third", 2), ("disabled", 3)]
    );
    assert!(enabled_order_changed(&moved_forward, &moved_backward));
}

fn path_sort_pairs(entries: &[crate::app::config::ConfigEntry]) -> Vec<(&str, i64)> {
    entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry.sort))
        .collect()
}

#[test]
fn reordering_clamps_within_enabled_and_disabled_groups() {
    let mut enabled_a = entry("enabled-a", 0);
    enabled_a.enabled = true;
    let mut enabled_b = entry("enabled-b", 1);
    enabled_b.enabled = true;
    let entries = vec![
        enabled_a,
        enabled_b,
        entry("disabled-a", 2),
        entry("disabled-b", 3),
    ];

    let enabled_to_end = reorder_snapshot(&entries, "enabled-a", 3).unwrap().unwrap();
    assert_eq!(
        path_sort_pairs(&enabled_to_end),
        vec![
            ("enabled-b", 0),
            ("enabled-a", 1),
            ("disabled-a", 2),
            ("disabled-b", 3),
        ]
    );
    assert!(reorder_snapshot(&enabled_to_end, "enabled-a", 3).unwrap().is_none());

    let disabled_to_front = reorder_snapshot(&entries, "disabled-b", 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        path_sort_pairs(&disabled_to_front),
        vec![
            ("enabled-a", 0),
            ("enabled-b", 1),
            ("disabled-b", 2),
            ("disabled-a", 3),
        ]
    );
    assert!(reorder_snapshot(&disabled_to_front, "disabled-b", 0).unwrap().is_none());
}

#[test]
fn appends_new_sort_to_visual_end() {
    let entries = vec![entry("first", -2), entry("second", 7)];
    assert_eq!(next_sort(&entries), 8);
    assert_eq!(next_sort(&[]), 0);
}

#[test]
fn normalizes_sort_after_deletion() {
    let mut removed = entry("removed", 8);
    removed.enabled = true;
    let entries = vec![removed, entry("first", 20), entry("second", 3)];
    let (removed, remaining) = remove_and_normalize(&entries, "removed").unwrap();
    assert!(removed.enabled);
    assert_eq!(remaining[0].path, "second");
    assert_eq!(remaining[0].sort, 0);
    assert_eq!(remaining[1].sort, 1);
}
