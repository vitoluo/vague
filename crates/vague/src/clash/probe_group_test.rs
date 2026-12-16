use serde_json::json;

use super::*;

#[test]
fn injects_non_global_groups_and_static_proxies_preserving_order() {
    let mut merged = json!({
        "proxy-groups": [
            { "name": "GLOBAL", "type": "select", "proxies": ["Auto"] },
            { "name": "Auto", "type": "url-test", "proxies": ["NodeA"] },
            { "name": "Fallback", "type": "select", "proxies": ["NodeB"] }
        ],
        "proxies": [
            { "name": "NodeA", "type": "ss" },
            { "name": "DIRECT", "type": "direct" },
            { "name": "NodeB", "type": "vmess" },
            { "name": "NodeA", "type": "ss" }
        ],
        "proxy-providers": {
            "SubProvider": { "type": "http" }
        }
    });

    let injected = inject_probe_group(&mut merged).unwrap();
    assert_eq!(injected.name, "ProbeProxy");
    assert_eq!(injected.name, DEFAULT_PROBE_GROUP_NAME);
    assert_eq!(injected.members, vec!["Auto", "Fallback", "NodeA", "NodeB"]);

    let groups = merged["proxy-groups"].as_array().unwrap();
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[3]["name"], DEFAULT_PROBE_GROUP_NAME);
    assert_eq!(groups[3]["type"], "select");
    assert_eq!(
        groups[3]["proxies"],
        json!(["Auto", "Fallback", "NodeA", "NodeB"])
    );
}

#[test]
fn skips_injection_when_no_usable_members_exist() {
    let mut merged = json!({
        "proxy-groups": [
            { "name": "GLOBAL", "type": "select", "proxies": ["DIRECT"] }
        ],
        "proxies": [
            { "name": "DIRECT", "type": "direct" },
            { "name": "REJECT", "type": "reject" }
        ]
    });
    assert!(inject_probe_group(&mut merged).is_none());
    assert_eq!(merged["proxy-groups"].as_array().unwrap().len(), 1);
}

#[test]
fn avoids_case_insensitive_name_collisions_in_groups_and_proxies() {
    let mut merged = json!({
        "proxy-groups": [
            { "name": "probeproxy", "type": "select", "proxies": ["NodeA"] }
        ],
        "proxies": [
            { "name": "ProbeProxy-1", "type": "ss" },
            { "name": "NodeA", "type": "ss" }
        ]
    });

    let injected = inject_probe_group(&mut merged).unwrap();
    assert_eq!(injected.name, "ProbeProxy-2");
    assert_eq!(
        injected.members,
        vec!["probeproxy", "ProbeProxy-1", "NodeA"]
    );
}
