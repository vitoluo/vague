use super::{AddressFamily, collect_family_routes, list_route_request, list_routes_with};
use netlink_packet_core::{DoneMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::RouteMessage;
use route_manager::Route;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn route_requests_dump_both_complete_address_families_without_filters() {
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let buffer = list_route_request(family);
        let request = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buffer).unwrap();

        assert_eq!(
            request.header.flags,
            netlink_packet_core::NLM_F_REQUEST | netlink_packet_core::NLM_F_DUMP
        );
        match request.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(route)) => {
                assert_eq!(route.header.address_family, family);
                assert!(route.attributes.is_empty());
            }
            payload => panic!("请求 payload 不匹配：{payload:?}"),
        }
    }
}

#[test]
fn requests_ipv4_then_ipv6_and_merges_results_in_family_order() {
    let ipv4_first = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
    let ipv4_second = Route::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24);
    let ipv6_first = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128);
    let mut requested_families = Vec::new();
    let combined = list_routes_with(true, |family| {
        requested_families.push(family);
        if family == AddressFamily::Inet {
            Ok(vec![ipv4_first.clone(), ipv4_second.clone()])
        } else {
            Ok(vec![ipv6_first.clone()])
        }
    })
    .unwrap();

    assert_eq!(
        requested_families,
        vec![AddressFamily::Inet, AddressFamily::Inet6]
    );
    assert_eq!(combined, vec![ipv4_first, ipv4_second, ipv6_first]);
}

#[test]
fn skips_ipv6_dump_when_ipv6_stack_unavailable() {
    let ipv4 = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
    let mut requested_families = Vec::new();
    let result = list_routes_with(false, |family| {
        requested_families.push(family);
        Ok(vec![ipv4.clone()])
    })
    .unwrap();

    assert_eq!(requested_families, vec![AddressFamily::Inet]);
    assert_eq!(result, vec![ipv4]);
}

#[test]
fn collects_synthetic_route_messages_until_dump_completion() {
    let mut buffer = encoded_route_message(default_route_message(AddressFamily::Inet));
    buffer.extend(encode_done_message(DoneMessage::default()));

    let routes = collect_family_routes(AddressFamily::Inet, || Ok(buffer.clone())).unwrap();

    assert_eq!(routes.len(), 1);
}

#[test]
fn one_family_failure_does_not_return_a_partial_dual_stack_table() {
    let route = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
    let mut requested_families = Vec::new();

    let result = list_routes_with(true, |family| {
        requested_families.push(family);
        if family == AddressFamily::Inet {
            Ok(vec![route.clone()])
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "注入的 IPv6 dump 失败",
            ))
        }
    });

    assert_eq!(
        requested_families,
        vec![AddressFamily::Inet, AddressFamily::Inet6]
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn interrupted_or_incomplete_dump_returns_no_partial_family() {
    let valid_message = encoded_noop_message(0);
    let interrupted_message = encoded_noop_message(netlink_packet_core::NLM_F_DUMP_INTR);
    let mut interrupted_dump = valid_message;
    interrupted_dump.extend(interrupted_message);

    let error =
        collect_family_routes(AddressFamily::Inet, || Ok(interrupted_dump.clone())).unwrap_err();
    assert!(error.to_string().contains("被内核标记为中断"));

    let incomplete_message = encoded_noop_message(0);
    let mut receive_count = 0;
    let error = collect_family_routes(AddressFamily::Inet, || {
        receive_count += 1;
        if receive_count == 1 {
            Ok(incomplete_message.clone())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "注入的 dump 中断",
            ))
        }
    })
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(receive_count, 2);
}

#[test]
fn nonzero_done_status_fails_the_family_dump() {
    let mut done = DoneMessage::default();
    done.code = -libc::EIO;
    let buffer = encode_done_message(done);

    let error = collect_family_routes(AddressFamily::Inet, || Ok(buffer.clone())).unwrap_err();

    assert!(error.to_string().contains("内核状态码"));
}

fn default_route_message(family: AddressFamily) -> RouteMessage {
    let mut route = RouteMessage::default();
    route.header.address_family = family;
    route.header.table = 254;
    route
}

fn encoded_route_message(route: RouteMessage) -> Vec<u8> {
    let mut message = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::NewRoute(route)),
    );
    message.finalize();
    let mut buffer = vec![0; message.header.length as usize];
    message.serialize(&mut buffer);
    buffer
}

fn encoded_noop_message(flags: u16) -> Vec<u8> {
    let mut header = NetlinkHeader::default();
    header.flags = flags;
    let mut message = NetlinkMessage::<RouteNetlinkMessage>::new(header, NetlinkPayload::Noop);
    message.finalize();
    let mut buffer = vec![0; message.header.length as usize];
    message.serialize(&mut buffer);
    buffer
}

fn encode_done_message(done: DoneMessage) -> Vec<u8> {
    let mut message = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::<RouteNetlinkMessage>::Done(done),
    );
    message.finalize();
    let mut buffer = vec![0; message.header.length as usize];
    message.serialize(&mut buffer);
    buffer
}
