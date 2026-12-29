use super::*;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX,
    FWPM_CONDITION_EMBEDDED_PROTOCOL, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX, FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
    FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
};

fn guid_tuple(guid: GUID) -> (u32, u16, u16, [u8; 8]) {
    (guid.data1, guid.data2, guid.data3, guid.data4)
}

#[test]
fn route_exception_uses_the_configured_next_hop_interface() {
    let condition = next_hop_condition(41);
    let actual = condition.fieldKey;
    let expected = FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX;
    assert_eq!(
        (actual.data1, actual.data2, actual.data3, actual.data4),
        (
            expected.data1,
            expected.data2,
            expected.data3,
            expected.data4
        )
    );
    assert_eq!(condition.matchType, FWP_MATCH_EQUAL);
    assert_eq!(condition.conditionValue.r#type, FWP_UINT32);
    // SAFETY: next_hop_condition 使用 FWP_UINT32 联合字段保存该值。
    assert_eq!(unsafe { condition.conditionValue.Anonymous.uint32 }, 41);
}

#[test]
fn route_exception_uses_the_configured_port() {
    let condition = remote_port_condition(5353);
    // SAFETY: remote_port_condition 使用 FWP_UINT16 联合字段保存该值。
    assert_eq!(unsafe { condition.conditionValue.Anonymous.uint16 }, 5353);
}

#[test]
fn filters_cover_tcp_and_udp_for_both_ip_families() {
    assert_eq!(
        FILTER_TARGETS,
        [
            (Layer::ConnectV4, Transport::Tcp),
            (Layer::ConnectV4, Transport::Udp),
            (Layer::ConnectV6, Transport::Tcp),
            (Layer::ConnectV6, Transport::Udp),
        ]
    );
    assert_eq!((TCP_PROTOCOL, UDP_PROTOCOL), (6, 17));
}

#[test]
fn inbound_icmp_unreachable_rules_cover_ipv4_and_ipv6_udp_port_unreachable() {
    assert_eq!(ICMP_UNREACHABLE_TARGETS.len(), 2);

    let v4 = ICMP_UNREACHABLE_TARGETS[0];
    assert_eq!(
        guid_tuple(v4.layer_key),
        guid_tuple(FWPM_LAYER_INBOUND_ICMP_ERROR_V4)
    );
    let v4_conditions = build_icmp_unreachable_conditions(41, v4);
    assert_icmp_unreachable_conditions(&v4_conditions, 41, 3, 3);

    let v6 = ICMP_UNREACHABLE_TARGETS[1];
    assert_eq!(
        guid_tuple(v6.layer_key),
        guid_tuple(FWPM_LAYER_INBOUND_ICMP_ERROR_V6)
    );
    let v6_conditions = build_icmp_unreachable_conditions(41, v6);
    assert_icmp_unreachable_conditions(&v6_conditions, 41, 1, 4);
}

fn assert_icmp_unreachable_conditions(
    conditions: &[FWPM_FILTER_CONDITION0; 4],
    expected_if_index: u32,
    expected_type: u16,
    expected_code: u16,
) {
    assert_eq!(
        guid_tuple(conditions[0].fieldKey),
        guid_tuple(FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX)
    );
    assert_eq!(conditions[0].matchType, FWP_MATCH_EQUAL);
    assert_eq!(conditions[0].conditionValue.r#type, FWP_UINT32);
    assert_eq!(
        // SAFETY: `arrival_interface_condition` 使用 `FWP_UINT32` 联合字段保存接口索引。
        unsafe { conditions[0].conditionValue.Anonymous.uint32 },
        expected_if_index
    );

    assert_eq!(
        guid_tuple(conditions[1].fieldKey),
        guid_tuple(FWPM_CONDITION_EMBEDDED_PROTOCOL)
    );
    assert_eq!(conditions[1].matchType, FWP_MATCH_EQUAL);
    assert_eq!(conditions[1].conditionValue.r#type, FWP_UINT8);
    assert_eq!(
        // SAFETY: `embedded_protocol_condition` 使用 `FWP_UINT8` 联合字段保存协议号。
        unsafe { conditions[1].conditionValue.Anonymous.uint8 },
        UDP_PROTOCOL
    );

    assert_eq!(
        guid_tuple(conditions[2].fieldKey),
        guid_tuple(FWPM_CONDITION_IP_LOCAL_PORT)
    );
    assert_eq!(conditions[2].matchType, FWP_MATCH_EQUAL);
    assert_eq!(conditions[2].conditionValue.r#type, FWP_UINT16);
    assert_eq!(
        // SAFETY: `icmp_type_condition` 使用 `FWP_UINT16` 联合字段保存 ICMP 类型。
        unsafe { conditions[2].conditionValue.Anonymous.uint16 },
        expected_type
    );

    assert_eq!(
        guid_tuple(conditions[3].fieldKey),
        guid_tuple(FWPM_CONDITION_IP_REMOTE_PORT)
    );
    assert_eq!(conditions[3].matchType, FWP_MATCH_EQUAL);
    assert_eq!(conditions[3].conditionValue.r#type, FWP_UINT16);
    assert_eq!(
        // SAFETY: `icmp_code_condition` 使用 `FWP_UINT16` 联合字段保存 ICMP 代码。
        unsafe { conditions[3].conditionValue.Anonymous.uint16 },
        expected_code
    );
}
