#[cfg(feature = "client")]
use super::super::ClientSendQueue;
#[cfg(feature = "client")]
use super::super::{ControlMessage, DataPlaneState, FLAG_END_STREAM, FramePriority, IpcFrame};
#[cfg(feature = "server")]
use super::super::ServerSendQueue;
#[cfg(all(not(feature = "client"), feature = "server"))]
use super::super::{ControlMessage, FLAG_END_STREAM, FramePriority, IpcFrame};
#[cfg(feature = "server")]
use super::super::{
    TrackerSnapshot, TrafficSummary, encode_tracker_snapshot_chunks,
    encode_tracker_snapshot_chunks_with_limit,
};
#[cfg(feature = "server")]
use super::sample_connection;
use super::sample_rule;

#[cfg(feature = "client")]
#[test]
fn client_send_queue_orders_control_over_normal_over_stream_fifo_and_preempts() {
    let mut queue: ClientSendQueue<u32> = ClientSendQueue::new();

    queue.push_frame(
        IpcFrame::chunk(3, 0, ControlMessage::RulesChunk { rules: vec![sample_rule(0)] }),
        None,
    );
    queue.push_frame(
        IpcFrame::chunk(
            3,
            FLAG_END_STREAM,
            ControlMessage::RulesChunk { rules: vec![sample_rule(1)] },
        ),
        None,
    );
    queue.push_frame(IpcFrame::request(5, ControlMessage::CloseConnection { id: 10 }), Some(5));
    queue.push_frame(
        IpcFrame::push(2, ControlMessage::DataPlaneState { state: DataPlaneState::Running }),
        None,
    );

    let (first, _) = queue.pop_next().unwrap();
    assert_eq!(first.message.priority(), FramePriority::Control);

    let (second, waiter) = queue.pop_next().unwrap();
    assert_eq!(second.message.priority(), FramePriority::Normal);
    assert_eq!(waiter, Some(5));

    let (third, _) = queue.pop_next().unwrap();
    assert_eq!(third.message.priority(), FramePriority::Stream);
    assert!(!third.header.is_end_stream());

    queue.push_frame(IpcFrame::handshake(ControlMessage::Shutdown), None);
    let (preempt, _) = queue.pop_next().unwrap();
    assert_eq!(preempt.message.priority(), FramePriority::Control);

    let (last, _) = queue.pop_next().unwrap();
    assert_eq!(last.message.priority(), FramePriority::Stream);
    assert!(last.header.is_end_stream());
    assert!(queue.is_empty());
}

#[cfg(feature = "client")]
#[test]
fn client_send_queue_drain_waiters_returns_all_pending_waiters() {
    let mut queue: ClientSendQueue<&'static str> = ClientSendQueue::new();
    queue.push_frame(IpcFrame::handshake(ControlMessage::Shutdown), Some("ctrl"));
    queue.push_frame(IpcFrame::request(1, ControlMessage::GetRules), Some("norm-1"));
    queue.push_frame(IpcFrame::request(3, ControlMessage::GetRules), Some("norm-2"));
    queue.push_frame(
        IpcFrame::chunk(5, FLAG_END_STREAM, ControlMessage::RulesChunk { rules: vec![sample_rule(0)] }),
        Some("stream"),
    );

    let drained = queue.drain_waiters();
    assert_eq!(drained, vec!["ctrl", "norm-1", "norm-2", "stream"]);
    assert!(queue.is_empty());
}

#[cfg(feature = "server")]
#[test]
fn server_queue_replaces_tracker_chunks_without_affecting_rules_chunks() {
    let mut queue = ServerSendQueue::new();
    let rules_chunk = IpcFrame::chunk(
        13,
        FLAG_END_STREAM,
        ControlMessage::RulesChunk { rules: vec![sample_rule(0)] },
    );
    queue.push_frame(rules_chunk);

    let old_snap = TrackerSnapshot {
        summary: TrafficSummary { upload_rate: 1, download_rate: 2, total_upload: 3, total_download: 4 },
        connections: vec![sample_connection(1), sample_connection(2)],
        closed_connections: Vec::new(),
    };
    let old_chunks = encode_tracker_snapshot_chunks_with_limit(2, &old_snap, 220).unwrap();
    assert!(old_chunks.len() >= 2);
    queue.replace_tracker_chunks(old_chunks);

    let new_snap = TrackerSnapshot {
        summary: TrafficSummary { upload_rate: 100, download_rate: 200, total_upload: 300, total_download: 400 },
        connections: vec![sample_connection(9)],
        closed_connections: Vec::new(),
    };
    queue.replace_tracker_chunks(encode_tracker_snapshot_chunks(4, &new_snap).unwrap());

    let (mut seen_rules, mut seen_tracker_stream_4) = (false, false);
    while let Some(frame) = queue.pop_next_with(|| 100) {
        match frame.message {
            ControlMessage::RulesChunk { rules } => {
                assert_eq!((frame.header.stream_id, rules.len()), (13, 1));
                seen_rules = true;
            }
            ControlMessage::TrackerSnapshotChunk { summary, connections, closed_connections } => {
                assert_eq!(frame.header.stream_id, 4);
                assert_eq!(summary.unwrap().upload_rate, 100);
                assert_eq!((connections.len(), connections[0].id), (1, 9));
                assert!(closed_connections.is_empty());
                seen_tracker_stream_4 = true;
            }
            _ => panic!("非预期的队列帧"),
        }
    }
    assert!(seen_rules && seen_tracker_stream_4);
}

#[cfg(feature = "server")]
#[test]
fn telemetry_queue_supports_memory_overwrite_bounded_logs_and_preemption() {
    let mut queue = ServerSendQueue::new();
    assert!(queue.is_empty());

    queue.replace_memory(IpcFrame::push(2, ControlMessage::Memory { bytes: 111 }));
    queue.replace_memory(IpcFrame::push(4, ControlMessage::Memory { bytes: 222 }));
    assert!(!queue.is_empty());

    for idx in 0..1030 {
        queue.push_log(IpcFrame::push(
            (idx as u64) * 2 + 6,
            ControlMessage::Log {
                time: "2026-12-16 00:00:00.000".to_owned(),
                level: "INFO".to_owned(),
                message: format!("msg-{idx}"),
            },
        ));
    }

    queue.push_frame(IpcFrame::handshake(ControlMessage::Ready));
    queue.push_frame(IpcFrame::request(1, ControlMessage::GetRules));

    let mut next_push = 10_000_u64;
    let mut gen_push = || {
        let id = next_push;
        next_push += 2;
        id
    };

    let ctrl = queue.pop_next_with(&mut gen_push).unwrap();
    assert_eq!(ctrl.message.priority(), FramePriority::Control);
    let norm = queue.pop_next_with(&mut gen_push).unwrap();
    assert_eq!(norm.message.priority(), FramePriority::Normal);

    let drop_warn = queue.pop_next_with(&mut gen_push).unwrap();
    assert_eq!(drop_warn.header.stream_id, 10_000);
    match drop_warn.message {
        ControlMessage::Log { level, message, .. } => {
            assert_eq!(level, "WARN");
            assert!(message.contains("6 条日志"));
        }
        _ => panic!("预期收到丢弃汇总日志帧"),
    }

    let mut seen_mem = None;
    let mut log_msgs = Vec::new();
    while let Some(frame) = queue.pop_next_with(&mut gen_push) {
        match frame.message {
            ControlMessage::Memory { bytes } => seen_mem = Some(bytes),
            ControlMessage::Log { message, .. } => log_msgs.push(message),
            _ => panic!("非预期的遥测帧"),
        }
    }
    assert_eq!(seen_mem, Some(222));
    assert_eq!(log_msgs.len(), 1024);
    assert_eq!(log_msgs.first().map(String::as_str), Some("msg-6"));
    assert_eq!(log_msgs.last().map(String::as_str), Some("msg-1029"));
    assert!(queue.is_empty());
}

#[cfg(feature = "server")]
#[test]
fn dropped_logs_drains_even_when_all_other_streams_are_empty_and_round_robins() {
    let mut queue = ServerSendQueue::new();
    for idx in 0..1025 {
        queue.push_log(IpcFrame::push(
            (idx as u64) * 2 + 2,
            ControlMessage::Log {
                time: "t".to_owned(),
                level: "INFO".to_owned(),
                message: format!("m-{idx}"),
            },
        ));
    }
    for _ in 0..1025 {
        assert!(queue.pop_next_with(|| 888).is_some());
    }
    assert!(queue.is_empty());

    let mut fair_queue = ServerSendQueue::new();
    fair_queue.push_frame(IpcFrame::chunk(
        1,
        FLAG_END_STREAM,
        ControlMessage::RulesChunk { rules: vec![sample_rule(0)] },
    ));
    fair_queue.push_frame(IpcFrame::chunk(
        3,
        FLAG_END_STREAM,
        ControlMessage::RulesChunk { rules: vec![sample_rule(1)] },
    ));
    fair_queue.push_log(IpcFrame::push(
        2,
        ControlMessage::Log {
            time: "t".to_owned(),
            level: "INFO".to_owned(),
            message: "fair-1".to_owned(),
        },
    ));
    fair_queue.replace_memory(IpcFrame::push(4, ControlMessage::Memory { bytes: 512 }));

    let mut order = Vec::new();
    while let Some(frame) = fair_queue.pop_next_with(|| 900) {
        let tag = match frame.message {
            ControlMessage::RulesChunk { .. } => "rules",
            ControlMessage::Log { .. } => "log",
            ControlMessage::Memory { .. } => "memory",
            _ => "other",
        };
        order.push(tag);
    }
    assert_eq!(order, vec!["rules", "log", "memory", "rules"]);
    assert!(fair_queue.is_empty());
}
