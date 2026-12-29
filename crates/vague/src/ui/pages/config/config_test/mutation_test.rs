use crate::config::app_config::{ConfigEntry, SourceType};
use crate::ui::pages::config::snapshot::{remove_and_normalize, toggle_snapshot};

fn entry(path: &str, enabled: bool, sort: i64) -> ConfigEntry {
    ConfigEntry {
        name: path.to_string(),
        enabled,
        source_type: SourceType::Http,
        source_uri: format!("https://example.com/{path}.yaml"),
        sort,
        path: path.to_string(),
    }
}

#[test]
fn toggle_snapshot_moves_enabled_entries_first() {
    let items = vec![entry("a", true, 0), entry("b", false, 1)];
    let (updated, enabled) = toggle_snapshot(&items, "b").unwrap_or_default();
    assert!(enabled);
    assert!(updated.iter().all(|e| e.enabled));
}

#[test]
fn remove_and_normalize_reindexes_sort() {
    let items = vec![entry("a", true, 0), entry("b", true, 1), entry("c", false, 2)];
    let (removed, remaining) = remove_and_normalize(&items, "b").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(removed.path, "b");
    assert_eq!(remaining.iter().map(|e| e.sort).collect::<Vec<_>>(), vec![0, 1]);
}
