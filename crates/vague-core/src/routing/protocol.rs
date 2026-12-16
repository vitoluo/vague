//! 零分配传输层协议报文嗅探。

/// QUIC 长包头版本号白名单（仅包含采用双字节独立 CID 长度线格式的版本）。
const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;
const QUIC_IETF_DRAFT_MIN: u32 = 0xff00_0016;
const QUIC_IETF_DRAFT_MAX: u32 = 0xff00_00ff;
const QUIC_MVFST_27: u32 = 0xface_b002;
const QUIC_MVFST_EXP: u32 = 0xface_b00e;
const QUIC_MVFST_MIN: u32 = 0xface_b010;
const QUIC_MVFST_MAX: u32 = 0xface_b0ff;

/// QUIC v1/v2 允许的最大 Connection ID 长度（RFC 9000 Section 17.2）。
const MAX_QUIC_CID_LEN: usize = 20;

/// 判断 UDP 负载是否为 QUIC Long Header 握手包（Initial / 0-RTT / Handshake）。
///
/// 要求最高两位（Header Form + Fixed Bit）同时置 1（`0xC0`），
/// 不兼容 RFC 9287 Fixed Bit Greasing，以此换取极低误判率。
/// Retry 与 Version Negotiation 包不视为可阻断握手包。
pub fn is_quic_long_header(payload: &[u8]) -> bool {
    check_quic_long_packet(payload).is_some()
}

/// 零分配判断 UDP 负载是否为 QUIC Initial 握手包。
pub fn is_quic_initial(payload: &[u8]) -> bool {
    check_quic_long_packet(payload) == Some(true)
}

fn check_quic_long_packet(payload: &[u8]) -> Option<bool> {
    if payload.len() < 7 || (payload[0] & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    if !is_supported_quic_version(version) {
        return None;
    }
    let is_initial = classify_long_packet_is_initial(version, (payload[0] & 0x30) >> 4)?;
    let mut offset = skip_quic_cids(payload)?;
    if is_initial {
        let (token_len, next_offset) = read_quic_varint(payload, offset)?;
        offset = next_offset
            .checked_add(token_len)
            .filter(|&end| end <= payload.len())?;
    }
    let (pkt_len, next_offset) = read_quic_varint(payload, offset)?;
    (pkt_len > 0
        && next_offset
            .checked_add(pkt_len)
            .is_some_and(|end| end <= payload.len()))
    .then_some(is_initial)
}

/// 区分 Initial 与其他可拦截长包头类型；Retry 返回 None。
fn classify_long_packet_is_initial(version: u32, packet_type: u8) -> Option<bool> {
    if version == QUIC_VERSION_2 {
        // RFC 9369: QUIC v2 将包类型重排为 0=Retry, 1=Initial, 2=0-RTT, 3=Handshake。
        match packet_type {
            1 => Some(true),
            2 | 3 => Some(false),
            _ => None,
        }
    } else {
        // RFC 9000 / draft-22+ / mvfst: 0=Initial, 1=0-RTT, 2=Handshake, 3=Retry。
        match packet_type {
            0 => Some(true),
            1 | 2 => Some(false),
            _ => None,
        }
    }
}

/// 校验并跳过 DCID 与 SCID，返回后续负载起始偏移。
fn skip_quic_cids(payload: &[u8]) -> Option<usize> {
    let dcid_len = usize::from(payload[5]);
    if dcid_len > MAX_QUIC_CID_LEN {
        return None;
    }
    let scid_len_pos = 6 + dcid_len;
    let scid_len = usize::from(*payload.get(scid_len_pos)?);
    if scid_len > MAX_QUIC_CID_LEN {
        return None;
    }
    let offset = scid_len_pos + 1 + scid_len;
    (offset <= payload.len()).then_some(offset)
}

fn is_supported_quic_version(version: u32) -> bool {
    matches!(
        version,
        QUIC_VERSION_1
            | QUIC_VERSION_2
            | QUIC_IETF_DRAFT_MIN..=QUIC_IETF_DRAFT_MAX
            | QUIC_MVFST_27
            | QUIC_MVFST_EXP
            | QUIC_MVFST_MIN..=QUIC_MVFST_MAX
    )
}

/// 按 RFC 9000 Section 16 解码变长整数，返回 `(数值, 消费后的偏移)`。
fn read_quic_varint(buf: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *buf.get(offset)?;
    let (value, len) = match first >> 6 {
        0 => (u64::from(first & 0x3f), 1_usize),
        1 => {
            let b1 = *buf.get(offset + 1)?;
            (u64::from(u16::from_be_bytes([first & 0x3f, b1])), 2)
        }
        2 => {
            let slice = buf.get(offset..offset + 4)?;
            (
                u64::from(u32::from_be_bytes([
                    slice[0] & 0x3f,
                    slice[1],
                    slice[2],
                    slice[3],
                ])),
                4,
            )
        }
        _ => {
            let slice = buf.get(offset..offset + 8)?;
            (
                u64::from_be_bytes([
                    slice[0] & 0x3f,
                    slice[1],
                    slice[2],
                    slice[3],
                    slice[4],
                    slice[5],
                    slice[6],
                    slice[7],
                ]),
                8,
            )
        }
    };
    let parsed = usize::try_from(value).ok()?;
    Some((parsed, offset + len))
}

#[cfg(test)]
#[path = "protocol_test.rs"]
mod tests;
