use std::collections::HashMap;

use super::state::{LatencyState, build_group_states};
use crate::clash::api::{ProxyEntry, ProxyHistory};

fn make_entry(name: &str, type_: &str, all: Vec<&str>, delay: Option<u16>) -> ProxyEntry {
    ProxyEntry {
        name: name.to_string(),
        type_: type_.to_string(),
        all: all.into_iter().map(str::to_string).collect(),
        now: all_first_none(),
        test_url: None,
        history: delay.map_or_default(|d| vec![ProxyHistory { delay: d }]),
    }
}

fn all_first_none() -> Option<String> {
    None
}

#[test]
fn build_group_states_respects_probe_visibility() {
    let mut map = HashMap::new();
    map.insert(
        "PROXY".to_string(),
        make_entry("PROXY", "Selector", vec!["NODE-A", "PROBE"], None),
    );
    map.insert(
        "PROBE".to_string(),
        make_entry("PROBE", "Selector", vec!["NODE-A"], None),
    );
    map.insert("NODE-A".to_string(), make_entry("NODE-A", "Shadowsocks", vec![], Some(88)));

    let hidden = build_group_states(&map, Some("PROBE"), false);
    assert_eq!(hidden.len(), 1);
    assert_eq!(hidden.first().map(|g| g.nodes.len()), Some(1));
    assert_eq!(
        hidden
            .first()
            .and_then(|g| g.nodes.first())
            .map(|n| (n.latency, n.latency_state)),
        Some((88, LatencyState::Success))
    );

    let shown = build_group_states(&map, Some("PROBE"), true);
    assert_eq!(shown.len(), 2);
}
