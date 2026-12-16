use std::{
    collections::BTreeMap,
    ffi::OsStr,
    net::{IpAddr, Ipv4Addr},
};

use vague_core::routing::{RoutingMode, RuleSnapshotEntry};
use vague_core::tracker::{ConnectionSnapshot, InboundType, NetworkType};

use crate::SessionToken;

use super::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, IpcError, IpcFrame, ProxyListenerSnapshot,
    SnapshotValidationError, SsProxySnapshot, TunRuntimeSnapshot, decode_frame, encode_frame,
    map_transport_error,
};

mod chunk_test;
mod frame_test;
mod queue_test;

pub(super) fn valid_snapshot() -> DataPlaneSnapshot {
    DataPlaneSnapshot {
        system_proxy: ProxyListenerSnapshot {
            enabled: true,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port: 7890,
        },
        tun: TunRuntimeSnapshot {
            enabled: true,
            device: "clash".to_owned(),
            mtu: 1500,
            exclude_addresses: vec!["192.168.0.0/16".to_owned()],
        },
        ss_proxy: SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "ss-password-marker".to_owned(),
            user_psks: BTreeMap::from([("GLOBAL".to_owned(), "user-psk-marker".to_owned())]),
        },
        clash_executable: if cfg!(windows) {
            "C:\\app\\mihomo.exe".to_owned()
        } else {
            "/opt/vague/mihomo".to_owned()
        },
        routing_mode: RoutingMode::Rule,
        block_quic_proxy: true,
        probe_group_name: None,
    }
}

pub(super) fn sample_rule(index: usize) -> RuleSnapshotEntry {
    RuleSnapshotEntry {
        index,
        rule_type: "DOMAIN-SUFFIX".to_owned(),
        payload: format!("example-{index:04}.com"),
        outbound: "ProxyA".to_owned(),
        size: -1,
    }
}

pub(super) fn sample_connection(id: u64) -> ConnectionSnapshot {
    ConnectionSnapshot {
        id,
        inbound_type: InboundType::Tun,
        network: NetworkType::Tcp,
        host: format!("host-{id:04}.example"),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        source_port: 50000 + (id % 1000) as u16,
        process_name: Some("curl.exe".to_owned()),
        process_path: Some("C:\\Windows\\System32\\curl.exe".to_owned()),
        rule_type: "DOMAIN".to_owned(),
        rule_payload: format!("host-{id:04}.example"),
        outbound: "ProxyA".to_owned(),
        upload_bytes: 1024 * id,
        download_bytes: 4096 * id,
        upload_rate: 128,
        download_rate: 512,
        start_time: "2026-12-07T01:00:00+08:00".to_owned(),
    }
}

#[test]
fn protocol_error_text_does_not_include_a_token() {
    let error = IpcError::InvalidMessage;
    assert!(!error.to_string().contains("AbCdEf0123456789"));
}

#[test]
fn partial_frame_eof_is_reported_as_peer_disconnect() {
    assert_eq!(
        map_transport_error(std::io::Error::other("bytes remaining on stream")),
        IpcError::PeerDisconnected
    );
    assert_eq!(
        map_transport_error(std::io::Error::other("无关传输错误")),
        IpcError::EndpointUnavailable
    );
}

#[test]
fn auth_message_matches_only_the_expected_token() {
    let expected = SessionToken::from_argument(OsStr::new("AbCdEf0123456789")).unwrap();
    let wrong = SessionToken::from_argument(OsStr::new("0123456789AbCdEf")).unwrap();
    let message = ControlMessage::auth(&expected);

    assert!(message.auth_matches(&expected));
    assert!(!message.auth_matches(&wrong));
    assert!(!ControlMessage::Ready.auth_matches(&expected));
}

#[test]
fn data_plane_states_round_trip() {
    for state in [
        DataPlaneState::Stopped,
        DataPlaneState::Starting,
        DataPlaneState::Running,
        DataPlaneState::Failed,
    ] {
        let encoded =
            encode_frame(&IpcFrame::push(2, ControlMessage::DataPlaneState { state })).unwrap();
        let decoded = decode_frame(&encoded).unwrap();
        assert!(decoded.header.is_push() && decoded.header.is_end_stream());
        assert!(matches!(
            decoded.message,
            ControlMessage::DataPlaneState { state: actual } if actual == state
        ));
    }
}

#[test]
fn snapshot_validation_accepts_complete_generic_inputs() {
    assert!(valid_snapshot().validate().is_ok());

    let mut snapshot = valid_snapshot();
    snapshot.tun.device.clear();
    assert!(snapshot.validate().is_ok());
    snapshot.tun.apply_device_default();
    assert_eq!(snapshot.tun.device, "vague");
}

#[test]
fn snapshot_validation_rejects_invalid_required_values() {
    let mut snapshot = valid_snapshot();
    snapshot.tun.mtu = 1279;
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidTun));

    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.password.clear();
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.user_psks.clear();
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.user_psks = BTreeMap::from([("ProxyA".to_owned(), "user-psk".to_owned())]);
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.user_psks.insert(String::new(), "user-psk".to_owned());
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.user_psks.insert("ProxyA".to_owned(), "   ".to_owned());
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));
}

#[test]
fn snapshot_credentials_are_not_in_validation_errors() {
    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.password.clear();
    let error = snapshot.validate().unwrap_err();

    assert!(!format!("{error:?}").contains("ss-password-marker"));
    assert!(!format!("{error:?}").contains("user-psk-marker"));
}

#[test]
fn snapshot_validation_checks_probe_group_name_against_user_psks() {
    let mut snapshot = valid_snapshot();
    snapshot.probe_group_name = Some("__vague_probe__".to_owned());
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    snapshot.probe_group_name = Some("   ".to_owned());
    assert_eq!(snapshot.validate(), Err(SnapshotValidationError::InvalidSsProxy));

    snapshot
        .ss_proxy
        .user_psks
        .insert("__vague_probe__".to_owned(), "probe-psk".to_owned());
    snapshot.probe_group_name = Some("__vague_probe__".to_owned());
    assert_eq!(snapshot.validate(), Ok(()));
}
