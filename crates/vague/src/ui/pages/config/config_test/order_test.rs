use crate::config::app_config::{ConfigEntry, SourceType};
use crate::ui::pages::config::snapshot::{enabled_order_changed, reorder_snapshot};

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
fn reorder_snapshot_clamps_within_enabled_segment() {
    let items = vec![entry("a", true, 0), entry("b", true, 1), entry("c", false, 2)];
    let reordered = reorder_snapshot(&items, "a", 2).ok().flatten();
    assert!(reordered.is_some());
    let reordered = reordered.unwrap_or_default();
    assert_eq!(reordered.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), vec!["b", "a", "c"]);
    assert!(enabled_order_changed(&items, &reordered));
}
