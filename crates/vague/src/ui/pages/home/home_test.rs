use super::*;

#[test]
fn format_uptime_formats_hours_minutes_seconds() {
    assert_eq!(format_uptime(Duration::from_secs(0)), "0:00:00");
    assert_eq!(format_uptime(Duration::from_secs(65)), "0:01:05");
    assert_eq!(format_uptime(Duration::from_secs(3723)), "1:02:03");
}

#[test]
fn outbound_mode_label_maps_known_modes() {
    assert_eq!(outbound_mode_label("rule"), "规则模式");
    assert_eq!(outbound_mode_label("global"), "全局模式");
    assert_eq!(outbound_mode_label("direct"), "直连模式");
    assert_eq!(outbound_mode_label("unknown"), "—");
}
