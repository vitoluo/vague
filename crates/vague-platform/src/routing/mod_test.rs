use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use route_manager::Route;

use super::{filter_session_routes, ipv6_stack_available_from_linux, is_duplicate_route_event};
use crate::tun::Identity;

#[cfg(target_os = "windows")]
#[test]
fn windows_session_filter_uses_luid_and_legacy_index() {
    let identity = Identity {
        guid: 1,
        luid: 30,
        if_index: 3,
    };
    let current_luid = Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)
        .with_if_index(30)
        .with_luid(30);
    let legacy_index = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).with_if_index(3);
    let third_party_tun = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
        .with_if_index(4)
        .with_luid(40);

    let filtered = filter_session_routes(
        vec![current_luid, legacy_index, third_party_tun.clone()],
        &identity,
    );

    assert_eq!(filtered, vec![third_party_tun]);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_session_filter_uses_interface_index_and_preserves_third_party_routes() {
    #[cfg(target_os = "linux")]
    let identity = Identity {
        name: "tun0".to_owned(),
        if_index: 7,
    };
    #[cfg(target_os = "macos")]
    let identity = Identity {
        name: "utun7".to_owned(),
        if_index: 7,
    };

    let session_route = Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).with_if_index(7);
    let third_party_route = Route::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128).with_if_index(12);

    let filtered = filter_session_routes(vec![session_route, third_party_route.clone()], &identity);

    assert_eq!(filtered, vec![third_party_route]);
}

#[test]
fn duplicate_route_event_matches_platform_behavior() {
    let error = io::Error::new(io::ErrorKind::AlreadyExists, "duplicate");
    #[cfg(target_os = "macos")]
    assert!(is_duplicate_route_event(&error));
    #[cfg(not(target_os = "macos"))]
    assert!(!is_duplicate_route_event(&error));
}

#[test]
fn linux_ipv6_stack_detection_handles_socket_and_proc_states() {
    assert!(!ipv6_stack_available_from_linux(
        false,
        Ok("00000000000000000000000000000001 01 80 10 80 lo\n".to_owned()),
    ));
    assert!(ipv6_stack_available_from_linux(
        true,
        Ok("00000000000000000000000000000001 01 80 10 80 lo\n".to_owned()),
    ));
    assert!(!ipv6_stack_available_from_linux(true, Ok("   \n".to_owned())));
    assert!(!ipv6_stack_available_from_linux(
        true,
        Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
    ));
    assert!(ipv6_stack_available_from_linux(
        true,
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
    ));
}
