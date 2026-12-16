use bytes::{BufMut, Bytes, BytesMut};
use serde::Serialize;
use vague_core::routing::RuleSnapshotEntry;
use vague_core::tracker::{ConnectionSnapshot, TrackerSnapshot, TrafficSummary};

use super::message::ControlMessage;
use super::types::{
    FLAG_END_STREAM, FLAG_PUSH, FRAME_HEADER_LEN, FRAME_VERSION, FrameHeader, FramePriority,
    IpcError, IpcFrame, KNOWN_FLAGS_MASK, MAX_FRAME_LENGTH,
};

/// 将 `IpcFrame` 编码为 `[12 字节帧头] + [postcard 载荷]` 并校验不超过单帧上限。
pub fn encode_frame(frame: &IpcFrame) -> Result<Bytes, IpcError> {
    encode_frame_with_limit(frame, MAX_FRAME_LENGTH)
}

pub(crate) fn encode_frame_with_limit(
    frame: &IpcFrame,
    max_frame_len: usize,
) -> Result<Bytes, IpcError> {
    if frame.header.version != FRAME_VERSION
        || (frame.header.flags & !KNOWN_FLAGS_MASK) != 0
        || frame.header.priority != frame.message.priority()
    {
        return Err(IpcError::EncodeFailed);
    }
    let payload = postcard::to_stdvec(&frame.message).map_err(|_| IpcError::EncodeFailed)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(IpcError::FrameTooLarge)?;
    if total_len > max_frame_len {
        return Err(IpcError::FrameTooLarge);
    }

    let mut buffer = BytesMut::with_capacity(total_len);
    buffer.put_u8(frame.header.version);
    buffer.put_u8(frame.header.priority as u8);
    buffer.put_u8(frame.header.flags);
    buffer.put_u8(0);
    buffer.put_u64(frame.header.stream_id);
    buffer.extend_from_slice(&payload);
    Ok(buffer.freeze())
}

/// 校验并解码 `[12 字节帧头] + [postcard 载荷]`；拒绝任何非法头字段或尾随脏字节。
pub fn decode_frame(bytes: &[u8]) -> Result<IpcFrame, IpcError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(IpcError::InvalidMessage);
    }
    let version = bytes[0];
    if version != FRAME_VERSION {
        return Err(IpcError::InvalidMessage);
    }
    let priority = FramePriority::try_from(bytes[1])?;
    let flags = bytes[2];
    if (flags & !KNOWN_FLAGS_MASK) != 0 || bytes[3] != 0 {
        return Err(IpcError::InvalidMessage);
    }
    let stream_id = u64::from_be_bytes([
        bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
    ]);

    let (message, remainder) =
        postcard::take_from_bytes::<ControlMessage>(&bytes[FRAME_HEADER_LEN..])
            .map_err(|_| IpcError::InvalidMessage)?;
    if !remainder.is_empty() || priority != message.priority() {
        return Err(IpcError::InvalidMessage);
    }

    Ok(IpcFrame {
        header: FrameHeader {
            version,
            priority,
            flags,
            stream_id,
        },
        message,
    })
}

pub(super) fn serialized_size<T: Serialize>(value: &T) -> Result<usize, IpcError> {
    postcard::serialize_with_flavor(value, postcard::ser_flavors::Size::default())
        .map_err(|_| IpcError::EncodeFailed)
}

fn encoded_frame_len(message: &ControlMessage) -> Result<usize, IpcError> {
    let payload_len = serialized_size(message)?;
    FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(IpcError::FrameTooLarge)
}

pub(super) fn varint_usize_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// 按零分配单遍预算计算从 `start` 起可装入单帧的最大切片结束位置；若首条即超限则返回 `start`。
fn pack_chunk_end<T: Serialize>(
    items: &[T],
    start: usize,
    base_without_vec_len: usize,
    max_frame_len: usize,
) -> Result<usize, IpcError> {
    let mut end = start;
    let mut items_bytes = 0usize;
    while end < items.len() {
        let item_len = serialized_size(&items[end])?;
        let next_count = end - start + 1;
        let next_items_bytes = items_bytes
            .checked_add(item_len)
            .ok_or(IpcError::FrameTooLarge)?;
        let candidate_len = base_without_vec_len
            .checked_add(varint_usize_len(next_count))
            .and_then(|value| value.checked_add(next_items_bytes))
            .ok_or(IpcError::FrameTooLarge)?;
        if candidate_len > max_frame_len {
            break;
        }
        items_bytes = next_items_bytes;
        end += 1;
    }
    Ok(end)
}

/// 按单帧字节上限将规则列表拆分为 `RulesChunk` 流式帧序列。
pub fn encode_rules_chunks(
    stream_id: u64,
    rules: &[RuleSnapshotEntry],
) -> Result<Vec<IpcFrame>, IpcError> {
    encode_rules_chunks_with_limit(stream_id, rules, MAX_FRAME_LENGTH)
}

pub(crate) fn encode_rules_chunks_with_limit(
    stream_id: u64,
    rules: &[RuleSnapshotEntry],
    max_frame_len: usize,
) -> Result<Vec<IpcFrame>, IpcError> {
    let empty_len = encoded_frame_len(&ControlMessage::RulesChunk { rules: Vec::new() })?;
    if rules.is_empty() {
        if empty_len > max_frame_len {
            return Err(IpcError::FrameTooLarge);
        }
        return Ok(vec![IpcFrame::chunk(
            stream_id,
            FLAG_END_STREAM,
            ControlMessage::RulesChunk { rules: Vec::new() },
        )]);
    }

    let base_without_vec_len = empty_len.saturating_sub(1);
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < rules.len() {
        let end = pack_chunk_end(rules, start, base_without_vec_len, max_frame_len)?;
        if end == start {
            return Err(IpcError::FrameTooLarge);
        }
        let flags = if end == rules.len() { FLAG_END_STREAM } else { 0 };
        chunks.push(IpcFrame::chunk(
            stream_id,
            flags,
            ControlMessage::RulesChunk {
                rules: rules[start..end].to_vec(),
            },
        ));
        start = end;
    }
    Ok(chunks)
}

#[allow(clippy::too_many_arguments)]
fn append_tracker_connection_chunks(
    chunks: &mut Vec<IpcFrame>,
    stream_id: u64,
    items: &[ConnectionSnapshot],
    is_closed: bool,
    full_summary: TrafficSummary,
    empty_with_summary: usize,
    empty_without_summary: usize,
    need_summary: &mut bool,
    max_frame_len: usize,
) -> Result<(), IpcError> {
    let mut idx = 0;
    while idx < items.len() {
        let summary = (*need_summary).then_some(full_summary);
        let empty_len = if *need_summary { empty_with_summary } else { empty_without_summary };
        let end = pack_chunk_end(items, idx, empty_len.saturating_sub(1), max_frame_len)?;
        if end == idx {
            if *need_summary {
                // 首帧仅带 summary 发出，后续分片再发连接条目。
                chunks.push(IpcFrame::chunk(
                    stream_id,
                    FLAG_PUSH,
                    ControlMessage::TrackerSnapshotChunk {
                        summary,
                        connections: Vec::new(),
                        closed_connections: Vec::new(),
                    },
                ));
                *need_summary = false;
                continue;
            }
            return Err(IpcError::FrameTooLarge);
        }
        let slice = items[idx..end].to_vec();
        let (connections, closed_connections) =
            if is_closed { (Vec::new(), slice) } else { (slice, Vec::new()) };
        chunks.push(IpcFrame::chunk(
            stream_id,
            FLAG_PUSH,
            ControlMessage::TrackerSnapshotChunk {
                summary,
                connections,
                closed_connections,
            },
        ));
        *need_summary = false;
        idx = end;
    }
    Ok(())
}

/// 按单帧字节上限将追踪器快照拆分为 `TrackerSnapshotChunk` 流式推送帧序列。
pub fn encode_tracker_snapshot_chunks(
    stream_id: u64,
    snapshot: &TrackerSnapshot,
) -> Result<Vec<IpcFrame>, IpcError> {
    encode_tracker_snapshot_chunks_with_limit(stream_id, snapshot, MAX_FRAME_LENGTH)
}

pub(crate) fn encode_tracker_snapshot_chunks_with_limit(
    stream_id: u64,
    snapshot: &TrackerSnapshot,
    max_frame_len: usize,
) -> Result<Vec<IpcFrame>, IpcError> {
    let empty_with_summary = encoded_frame_len(&ControlMessage::TrackerSnapshotChunk {
        summary: Some(snapshot.summary),
        connections: Vec::new(),
        closed_connections: Vec::new(),
    })?;
    if empty_with_summary > max_frame_len {
        return Err(IpcError::FrameTooLarge);
    }
    if snapshot.connections.is_empty() && snapshot.closed_connections.is_empty() {
        return Ok(vec![IpcFrame::chunk(
            stream_id,
            FLAG_PUSH | FLAG_END_STREAM,
            ControlMessage::TrackerSnapshotChunk {
                summary: Some(snapshot.summary),
                connections: Vec::new(),
                closed_connections: Vec::new(),
            },
        )]);
    }
    let empty_without_summary = encoded_frame_len(&ControlMessage::TrackerSnapshotChunk {
        summary: None,
        connections: Vec::new(),
        closed_connections: Vec::new(),
    })?;
    let mut chunks = Vec::new();
    let mut need_summary = true;
    for (items, is_closed) in [
        (snapshot.connections.as_slice(), false),
        (snapshot.closed_connections.as_slice(), true),
    ] {
        append_tracker_connection_chunks(
            &mut chunks,
            stream_id,
            items,
            is_closed,
            snapshot.summary,
            empty_with_summary,
            empty_without_summary,
            &mut need_summary,
            max_frame_len,
        )?;
    }
    if let Some(last) = chunks.last_mut() {
        last.header.flags |= FLAG_END_STREAM;
    }
    Ok(chunks)
}
