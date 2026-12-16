use vague_core::tracker::{TrackerSnapshot, TrafficSummary};

use super::super::{
    ControlMessage, FLAG_END_STREAM, FrameHeader, FramePriority, MAX_FRAME_LENGTH, decode_frame,
    encode_frame, encode_rules_chunks, encode_rules_chunks_with_limit,
    encode_tracker_snapshot_chunks_with_limit, serialized_size, varint_usize_len,
};
use super::{sample_connection, sample_rule};

#[test]
fn encode_rules_chunks_empty_and_multi_fragment() {
    let empty_chunks = encode_rules_chunks(1, &[]).unwrap();
    assert_eq!(empty_chunks.len(), 1);
    assert_eq!(
        empty_chunks[0].header,
        FrameHeader::new(FramePriority::Stream, FLAG_END_STREAM, 1)
    );

    let rules: Vec<_> = (0..40).map(sample_rule).collect();
    let rule_chunks = encode_rules_chunks_with_limit(15, &rules, 300).unwrap();
    assert!(rule_chunks.len() > 2);
    let mut reassembled_rules = Vec::new();
    for (idx, chunk) in rule_chunks.iter().enumerate() {
        let encoded = encode_frame(chunk).unwrap();
        assert!(encoded.len() <= 300);
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(decoded.header.is_end_stream(), idx + 1 == rule_chunks.len());
        assert_eq!(decoded.header.stream_id, 15);
        if let ControlMessage::RulesChunk { rules: part } = decoded.message {
            reassembled_rules.extend(part);
        } else {
            panic!("预期 RulesChunk");
        }
    }
    assert_eq!(reassembled_rules, rules);

    let huge_rules: Vec<_> = (0..40_000).map(sample_rule).collect();
    let huge_chunks = encode_rules_chunks(17, &huge_rules).unwrap();
    assert!(huge_chunks.len() >= 2);
    for chunk in &huge_chunks {
        assert!(encode_frame(chunk).unwrap().len() <= MAX_FRAME_LENGTH);
    }
}

#[test]
fn encode_tracker_snapshot_chunks_splits_and_reassembles() {
    let snapshot = TrackerSnapshot {
        summary: TrafficSummary { upload_rate: 123, download_rate: 456, total_upload: 789, total_download: 1011 },
        connections: (1..=25).map(sample_connection).collect(),
        closed_connections: (26..=35).map(sample_connection).collect(),
    };
    let snap_chunks = encode_tracker_snapshot_chunks_with_limit(8, &snapshot, 350).unwrap();
    assert!(snap_chunks.len() > 3);
    let (mut summary_out, mut conns_out, mut closed_out) = (None, Vec::new(), Vec::new());
    for (idx, chunk) in snap_chunks.iter().enumerate() {
        let encoded = encode_frame(chunk).unwrap();
        assert!(encoded.len() <= 350);
        let decoded = decode_frame(&encoded).unwrap();
        assert!(decoded.header.is_push() && decoded.header.stream_id == 8);
        assert_eq!(decoded.header.is_end_stream(), idx + 1 == snap_chunks.len());
        let ControlMessage::TrackerSnapshotChunk { summary, connections, closed_connections } = decoded.message else {
            panic!("预期 TrackerSnapshotChunk");
        };
        if idx == 0 {
            assert_eq!(summary, Some(snapshot.summary));
            summary_out = summary;
        } else {
            assert_eq!(summary, None);
        }
        conns_out.extend(connections);
        closed_out.extend(closed_connections);
    }
    assert_eq!(summary_out, Some(snapshot.summary));
    assert_eq!(conns_out, snapshot.connections);
    assert_eq!(closed_out, snapshot.closed_connections);
}

#[test]
fn encode_tracker_snapshot_chunks_handles_closed_only_connections() {
    let closed_only = TrackerSnapshot {
        summary: TrafficSummary { upload_rate: 1, download_rate: 2, total_upload: 3, total_download: 4 },
        connections: Vec::new(),
        closed_connections: (100..=105).map(sample_connection).collect(),
    };
    let closed_chunks = encode_tracker_snapshot_chunks_with_limit(10, &closed_only, 300).unwrap();
    let mut got_closed = Vec::new();
    for (idx, chunk) in closed_chunks.iter().enumerate() {
        let encoded = encode_frame(chunk).unwrap();
        assert!(encoded.len() <= 300);
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(decoded.header.is_end_stream(), idx + 1 == closed_chunks.len());
        let ControlMessage::TrackerSnapshotChunk { connections, closed_connections, .. } = decoded.message else {
            panic!("预期 TrackerSnapshotChunk");
        };
        assert!(connections.is_empty());
        got_closed.extend(closed_connections);
    }
    assert_eq!(got_closed, closed_only.closed_connections);
}

#[test]
fn zero_alloc_serialized_size_and_varint_len_match_postcard_encoding() {
    assert_eq!(varint_usize_len(0), 1);
    assert_eq!(varint_usize_len(127), 1);
    assert_eq!(varint_usize_len(128), 2);
    assert_eq!(varint_usize_len(16_383), 2);
    assert_eq!(varint_usize_len(16_384), 3);

    let msg = ControlMessage::RulesChunk {
        rules: (0..130).map(sample_rule).collect(),
    };
    assert_eq!(
        serialized_size(&msg).unwrap(),
        postcard::to_stdvec(&msg).unwrap().len()
    );
}
