use super::super::{
    ControlMessage, ErrorCode, FLAG_END_STREAM, FRAME_HEADER_LEN, FRAME_VERSION, IpcError,
    IpcFrame, decode_frame, encode_frame, encode_frame_with_limit,
};
use super::valid_snapshot;

#[test]
fn frame_header_and_apply_snapshot_round_trip() {
    let snapshot = valid_snapshot();
    let frame = IpcFrame::request(
        7,
        ControlMessage::ApplySnapshot {
            snapshot: snapshot.clone(),
        },
    );
    let encoded = encode_frame(&frame).unwrap();
    assert_eq!(encoded[0], FRAME_VERSION);
    assert_eq!(encoded[1], FLAG_END_STREAM);
    assert_eq!(encoded[2], 0);
    assert_eq!(u64::from_be_bytes(encoded[3..11].try_into().unwrap()), 7u64);

    let decoded = decode_frame(&encoded).unwrap();
    assert_eq!(decoded.header, frame.header);
    assert!(matches!(
        decoded.message,
        ControlMessage::ApplySnapshot { snapshot: inner } if inner == snapshot
    ));
}

#[test]
fn control_message_variants_round_trip() {
    for (stream_id, message) in [
        (1, ControlMessage::ReloadRules { rulesets: Some(vec!["LocalSet".into(), "ExtraSet".into()]) }),
        (1, ControlMessage::RulesReloaded),
        (5, ControlMessage::GetRules),
        (7, ControlMessage::CloseConnection { id: 99 }),
        (7, ControlMessage::ConnectionClosed { id: 99, closed: true }),
        (9, ControlMessage::CloseAllConnections),
        (9, ControlMessage::AllConnectionsClosed { count: 12 }),
        (0, ControlMessage::Error { code: ErrorCode::ProxyPortInUse }),
        (0, ControlMessage::Error { code: ErrorCode::ReloadRulesFailed }),
        (0, ControlMessage::Error { code: ErrorCode::PipelineUnavailable }),
    ] {
        let encoded = encode_frame(&IpcFrame::request(stream_id, message)).unwrap();
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(decoded.header.stream_id, stream_id);
    }
}

#[test]
fn decode_frame_rejects_invalid_headers_and_oversized_frames() {
    let encoded = encode_frame(&IpcFrame::handshake(ControlMessage::Ready)).unwrap();
    assert_eq!(decode_frame(&[1; 10]).err(), Some(IpcError::InvalidMessage));

    for (index, value, add_flag) in [(0, 2_u8, false), (1, 0x80, true), (2, 1, false)] {
        let mut mutated = encoded.to_vec();
        mutated[index] = if add_flag { mutated[index] | value } else { value };
        assert_eq!(decode_frame(&mutated).err(), Some(IpcError::InvalidMessage));
    }

    let normal_bytes = encode_frame(&IpcFrame::request(1, ControlMessage::GetRules)).unwrap();
    let mut trailing = normal_bytes.to_vec();
    trailing.push(0x00);
    assert_eq!(decode_frame(&trailing).err(), Some(IpcError::InvalidMessage));

    assert_eq!(
        encode_frame_with_limit(&IpcFrame::handshake(ControlMessage::Ready), FRAME_HEADER_LEN).err(),
        Some(IpcError::FrameTooLarge)
    );
}

#[test]
fn reload_probe_config_variants_preserve_version_priority_and_display() {
    assert_eq!(FRAME_VERSION, 1);
    assert_eq!(ErrorCode::ReloadProbeConfigFailed.to_string(), "探测配置重载失败");

    for (stream_id, message) in [
        (9_u64, ControlMessage::ReloadProbeConfig),
        (11_u64, ControlMessage::ProbeConfigReloaded),
    ] {
        let frame = IpcFrame::request(stream_id, message);
        assert_eq!(frame.message.priority(), super::super::FramePriority::Normal);
        let decoded = decode_frame(&encode_frame(&frame).unwrap()).unwrap();
        assert_eq!(decoded.header.stream_id, stream_id);
        assert_eq!(decoded.message.priority(), super::super::FramePriority::Normal);
        assert!(matches!(
            (stream_id, decoded.message),
            (9, ControlMessage::ReloadProbeConfig) | (11, ControlMessage::ProbeConfigReloaded)
        ));
    }

    let err_frame = IpcFrame::response(
        9,
        ControlMessage::Error {
            code: ErrorCode::ReloadProbeConfigFailed,
        },
    );
    let decoded_err = decode_frame(&encode_frame(&err_frame).unwrap()).unwrap();
    assert!(matches!(
        decoded_err.message,
        ControlMessage::Error {
            code: ErrorCode::ReloadProbeConfigFailed
        }
    ));
}

#[test]
fn reload_proxy_config_variants_preserve_version_priority_and_display() {
    assert_eq!(FRAME_VERSION, 1);
    assert_eq!(ErrorCode::ReloadProxyConfigFailed.to_string(), "代理配置重载失败");

    for (stream_id, message) in [
        (13_u64, ControlMessage::ReloadProxyConfig),
        (15_u64, ControlMessage::ProxyConfigReloaded),
    ] {
        let frame = IpcFrame::request(stream_id, message);
        assert_eq!(frame.message.priority(), super::super::FramePriority::Normal);
        let decoded = decode_frame(&encode_frame(&frame).unwrap()).unwrap();
        assert_eq!(decoded.header.stream_id, stream_id);
        assert_eq!(decoded.message.priority(), super::super::FramePriority::Normal);
        assert!(matches!(
            (stream_id, decoded.message),
            (13, ControlMessage::ReloadProxyConfig) | (15, ControlMessage::ProxyConfigReloaded)
        ));
    }

    let err_frame = IpcFrame::response(
        13,
        ControlMessage::Error {
            code: ErrorCode::ReloadProxyConfigFailed,
        },
    );
    let decoded_err = decode_frame(&encode_frame(&err_frame).unwrap()).unwrap();
    assert!(matches!(
        decoded_err.message,
        ControlMessage::Error {
            code: ErrorCode::ReloadProxyConfigFailed
        }
    ));
}

#[test]
fn reload_geodata_variants_preserve_version_priority_and_display() {
    assert_eq!(FRAME_VERSION, 1);
    assert_eq!(ErrorCode::ReloadGeoDataFailed.to_string(), "GeoData 重载失败");

    for (stream_id, message) in [
        (17_u64, ControlMessage::ReloadGeoData),
        (19_u64, ControlMessage::GeoDataReloaded),
    ] {
        let frame = IpcFrame::request(stream_id, message);
        assert_eq!(frame.message.priority(), super::super::FramePriority::Normal);
        let decoded = decode_frame(&encode_frame(&frame).unwrap()).unwrap();
        assert_eq!(decoded.header.stream_id, stream_id);
        assert_eq!(decoded.message.priority(), super::super::FramePriority::Normal);
        assert!(matches!(
            (stream_id, decoded.message),
            (17, ControlMessage::ReloadGeoData) | (19, ControlMessage::GeoDataReloaded)
        ));
    }

    let err_frame = IpcFrame::response(
        17,
        ControlMessage::Error {
            code: ErrorCode::ReloadGeoDataFailed,
        },
    );
    let decoded_err = decode_frame(&encode_frame(&err_frame).unwrap()).unwrap();
    assert!(matches!(
        decoded_err.message,
        ControlMessage::Error {
            code: ErrorCode::ReloadGeoDataFailed
        }
    ));
}
