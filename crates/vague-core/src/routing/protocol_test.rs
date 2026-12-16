use super::{is_quic_initial, is_quic_long_header};

fn push_quic_varint(buf: &mut Vec<u8>, value: u64) {
    if value < (1 << 6) {
        buf.push(value as u8);
    } else if value < (1 << 14) {
        let encoded = (value as u16) | 0x4000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    } else if value < (1 << 30) {
        let encoded = (value as u32) | 0x8000_0000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    } else {
        let encoded = value | 0xC000_0000_0000_0000;
        buf.extend_from_slice(&encoded.to_be_bytes());
    }
}

fn build_quic_long_packet(
    first_byte: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: Option<&[u8]>,
    body_len: usize,
    extra_tail: &[u8],
) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.push(first_byte);
    packet.extend_from_slice(&version.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(scid.len() as u8);
    packet.extend_from_slice(scid);
    if let Some(token) = token {
        push_quic_varint(&mut packet, token.len() as u64);
        packet.extend_from_slice(token);
    }
    push_quic_varint(&mut packet, body_len as u64);
    packet.resize(packet.len() + body_len, 0xaa);
    packet.extend_from_slice(extra_tail);
    packet
}

#[test]
fn matches_quic_v1_initial_0rtt_handshake_and_coalesced_packets() {
    let v1 = 0x0000_0001;
    let dcid = [0x11; 8];
    let scid = [0x22; 4];

    // v1 Initial（含非空 Token）
    let initial =
        build_quic_long_packet(0xC0, v1, &dcid, &scid, Some(&[0x01, 0x02, 0x03]), 32, &[]);
    assert!(is_quic_long_header(&initial));

    // v1 Initial（空 Token，合并第二帧 QUIC 包）
    let handshake = build_quic_long_packet(0xE0, v1, &dcid, &scid, None, 24, &[]);
    let coalesced = build_quic_long_packet(0xC3, v1, &dcid, &scid, Some(&[]), 16, &handshake);
    assert!(is_quic_long_header(&coalesced));

    // v1 0-RTT
    let zero_rtt = build_quic_long_packet(0xD0, v1, &dcid, &scid, None, 64, &[]);
    assert!(is_quic_long_header(&zero_rtt));

    // v1 Handshake（多字节 varint 长度）
    let large_handshake =
        build_quic_long_packet(0xE1, v1, &[0x33; 20], &[0x44; 20], None, 1200, &[]);
    assert!(is_quic_long_header(&large_handshake));
}

#[test]
fn matches_quic_v2_draft_22_plus_and_supported_mvfst_versions() {
    let dcid = [0x01; 8];
    let scid = [0x02; 8];

    // QUIC v2: 1=Initial（含 Token）, 2=0-RTT, 3=Handshake
    let v2 = 0x6b33_43cf;
    assert!(is_quic_long_header(&build_quic_long_packet(
        0xD0,
        v2,
        &dcid,
        &scid,
        Some(&[0x99; 4]),
        20,
        &[],
    )));
    assert!(is_quic_long_header(&build_quic_long_packet(
        0xE0,
        v2,
        &dcid,
        &scid,
        None,
        20,
        &[],
    )));
    assert!(is_quic_long_header(&build_quic_long_packet(
        0xF0,
        v2,
        &dcid,
        &scid,
        None,
        20,
        &[],
    )));

    // IETF draft-22+（含下界 0xff00_0016 与 draft-29）
    for draft in [0xff00_0016, 0xff00_001d, 0xff00_00ff] {
        assert!(is_quic_long_header(&build_quic_long_packet(
            0xC0,
            draft,
            &dcid,
            &scid,
            Some(&[]),
            12,
            &[],
        )));
    }

    // mvfst 双字节 CID 长度版本
    for mvfst in [0xface_b002, 0xface_b00e, 0xface_b010, 0xface_b0ff] {
        assert!(is_quic_long_header(&build_quic_long_packet(
            0xC0,
            mvfst,
            &dcid,
            &scid,
            Some(&[]),
            16,
            &[],
        )));
    }
}

#[test]
fn rejects_retry_old_versions_greasing_short_header_dns_and_malformed_packets() {
    let dcid = [0x11; 8];
    let scid = [0x22; 4];

    // v1 Retry (type=3 -> 0xF0) 与 v2 Retry (type=0 -> 0xC0) 均拒判
    assert!(!is_quic_long_header(&build_quic_long_packet(
        0xF0,
        0x0000_0001,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_long_header(&build_quic_long_packet(
        0xC0,
        0x6b33_43cf,
        &dcid,
        &scid,
        Some(&[]),
        24,
        &[],
    )));

    // 旧版 draft-00 / draft-21 与旧版 mvfst (0xface_b001) 拒判
    for legacy in [
        0xff00_0000,
        0xff00_0015,
        0xface_b001,
        0x0000_0000,
        0x1234_5678,
    ] {
        assert!(!is_quic_long_header(&build_quic_long_packet(
            0xC0,
            legacy,
            &dcid,
            &scid,
            Some(&[]),
            16,
            &[],
        )));
    }

    // Fixed Bit = 0 (RFC 9287 Greasing) 与 Short Header 拒判
    assert!(!is_quic_long_header(&build_quic_long_packet(
        0x80,
        0x0000_0001,
        &dcid,
        &scid,
        Some(&[]),
        16,
        &[],
    )));
    let short_header = [0x40, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04];
    assert!(!is_quic_long_header(&short_header));

    // 标准 DNS 查询报文不误判
    let dns_query = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    assert!(!is_quic_long_header(&dns_query));

    // 超长 DCID / SCID (> 20)
    assert!(!is_quic_long_header(&build_quic_long_packet(
        0xC0,
        0x0000_0001,
        &[0x11; 21],
        &scid,
        Some(&[]),
        16,
        &[],
    )));
    assert!(!is_quic_long_header(&build_quic_long_packet(
        0xC0,
        0x0000_0001,
        &dcid,
        &[0x22; 21],
        Some(&[]),
        16,
        &[],
    )));

    // 长度过短、截断 varint / token / payload、以及 pkt_len == 0
    assert!(!is_quic_long_header(&[]));
    assert!(!is_quic_long_header(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00]));

    let mut truncated_varint = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x80, 0x01];
    assert!(!is_quic_long_header(&truncated_varint));

    // token_len 声称 10 字节但实际截断
    truncated_varint.clear();
    truncated_varint.extend_from_slice(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x01]);
    assert!(!is_quic_long_header(&truncated_varint));

    // pkt_len 声称 32 字节但实际只有 10 字节
    let mut truncated_payload =
        build_quic_long_packet(0xC0, 0x0000_0001, &dcid, &scid, Some(&[]), 32, &[]);
    truncated_payload.truncate(truncated_payload.len() - 5);
    assert!(!is_quic_long_header(&truncated_payload));

    // pkt_len == 0
    let zero_len = build_quic_long_packet(0xC0, 0x0000_0001, &dcid, &scid, Some(&[]), 0, &[]);
    assert!(!is_quic_long_header(&zero_len));
}

#[test]
fn is_quic_initial_matches_only_initial_packets() {
    let dcid = [0x11; 8];
    let scid = [0x22; 4];

    // v1 / v2 / draft-22+ / mvfst Initial 均命中
    assert!(is_quic_initial(&build_quic_long_packet(
        0xC0,
        0x0000_0001,
        &dcid,
        &scid,
        Some(&[0x01, 0x02]),
        24,
        &[],
    )));
    assert!(is_quic_initial(&build_quic_long_packet(
        0xD0,
        0x6b33_43cf,
        &dcid,
        &scid,
        Some(&[]),
        24,
        &[],
    )));
    assert!(is_quic_initial(&build_quic_long_packet(
        0xC0,
        0xff00_001d,
        &dcid,
        &scid,
        Some(&[]),
        16,
        &[],
    )));
    assert!(is_quic_initial(&build_quic_long_packet(
        0xC0,
        0xface_b002,
        &dcid,
        &scid,
        Some(&[]),
        16,
        &[],
    )));

    // 0-RTT / Handshake / Retry / Short Header / DNS / 截断包均拒判
    assert!(!is_quic_initial(&build_quic_long_packet(
        0xD0,
        0x0000_0001,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_initial(&build_quic_long_packet(
        0xE0,
        0x0000_0001,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_initial(&build_quic_long_packet(
        0xE0,
        0x6b33_43cf,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_initial(&build_quic_long_packet(
        0xF0,
        0x6b33_43cf,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_initial(&build_quic_long_packet(
        0xF0,
        0x0000_0001,
        &dcid,
        &scid,
        None,
        24,
        &[],
    )));
    assert!(!is_quic_initial(&[0x40, 0x00, 0x00, 0x00, 0x01, 0x08]));
    assert!(!is_quic_initial(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00]));
}
