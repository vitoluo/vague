use vague_core::routing::RoutingMode;
use vague_core::tracker::{TrackerSnapshot, TrafficSummary};

use super::super::{
    ControlMessage, DataPlaneState, FLAG_END_STREAM, FramePriority, IpcFrame, PrioritySendQueue,
    encode_tracker_snapshot_chunks, encode_tracker_snapshot_chunks_with_limit,
};
use super::{sample_connection, sample_rule};

#[test]
fn priority_send_queue_orders_control_over_normal_over_stream_and_preempts() {
    let mut queue: PrioritySendQueue<u32> = PrioritySendQueue::new();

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
    assert_eq!(first.header.priority, FramePriority::Control);

    let (second, waiters) = queue.pop_next().unwrap();
    assert_eq!(second.header.priority, FramePriority::Normal);
    assert_eq!(waiters, vec![5]);

    let (third, _) = queue.pop_next().unwrap();
    assert_eq!(third.header.priority, FramePriority::Stream);
    assert!(!third.header.is_end_stream());

    queue.push_frame(IpcFrame::handshake(ControlMessage::Shutdown), None);
    let (preempt, _) = queue.pop_next().unwrap();
    assert_eq!(preempt.header.priority, FramePriority::Control);

    let (last, _) = queue.pop_next().unwrap();
    assert_eq!(last.header.priority, FramePriority::Stream);
    assert!(last.header.is_end_stream());
    assert!(queue.is_empty());
}

fn enqueue_coalescing_commands(queue: &mut PrioritySendQueue<&'static str>) {
    assert_eq!(
        queue.push_set_mode(IpcFrame::request(1, ControlMessage::SetMode { mode: RoutingMode::Global }), "w1"),
        None
    );
    assert_eq!(
        queue.push_set_mode(IpcFrame::request(3, ControlMessage::SetMode { mode: RoutingMode::Direct }), "w2"),
        Some("w1")
    );
    assert_eq!(queue.push_get_rules(IpcFrame::request(5, ControlMessage::GetRules), "r1"), None);
    assert_eq!(queue.push_get_rules(IpcFrame::request(7, ControlMessage::GetRules), "r2"), Some(5));
    assert_eq!(
        queue.push_close_all(IpcFrame::request(9, ControlMessage::CloseAllConnections), "c1"),
        None
    );
    assert_eq!(
        queue.push_close_all(IpcFrame::request(11, ControlMessage::CloseAllConnections), "c2"),
        Some(9)
    );
    let rules_chunk = IpcFrame::chunk(
        13,
        FLAG_END_STREAM,
        ControlMessage::RulesChunk { rules: vec![sample_rule(0)] },
    );
    queue.push_frame(rules_chunk, None);
}

fn enqueue_replaced_tracker_snapshots(queue: &mut PrioritySendQueue<&'static str>) {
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
}

#[test]
fn priority_send_queue_coalesces_all_four_single_slot_message_types() {
    let mut queue: PrioritySendQueue<&'static str> = PrioritySendQueue::new();
    enqueue_coalescing_commands(&mut queue);
    enqueue_replaced_tracker_snapshots(&mut queue);

    let (mode_frame, mode_waiters) = queue.pop_next().unwrap();
    assert_eq!((mode_frame.header.stream_id, mode_waiters), (3, vec!["w2"]));
    assert!(matches!(mode_frame.message, ControlMessage::SetMode { mode: RoutingMode::Direct }));

    let (rules_req, rules_waiters) = queue.pop_next().unwrap();
    assert_eq!((rules_req.header.stream_id, rules_waiters), (5, vec!["r1", "r2"]));

    let (close_req, close_waiters) = queue.pop_next().unwrap();
    assert_eq!((close_req.header.stream_id, close_waiters), (9, vec!["c1", "c2"]));

    let (mut seen_rules, mut seen_tracker_stream_4) = (false, false);
    while let Some((frame, _)) = queue.pop_next() {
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

#[test]
fn telemetry_queue_supports_memory_overwrite_bounded_logs_and_preemption() {
    let mut queue: PrioritySendQueue<&'static str> = PrioritySendQueue::new();
    assert!(queue.is_empty());

    // 1. Memory 单槽覆盖：仅保留最新采样。
    queue.replace_memory(IpcFrame::push(2, ControlMessage::Memory { bytes: 111 }));
    queue.replace_memory(IpcFrame::push(4, ControlMessage::Memory { bytes: 222 }));
    assert!(!queue.is_empty());

    // 2. Log 有界队列满时非阻塞丢弃最旧日志并记录丢弃数。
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

    // 3. Control 与 Normal 抢占 dropped_logs 汇总及所有 Stream。
    queue.push_frame(IpcFrame::handshake(ControlMessage::Ready), None);
    queue.push_frame(IpcFrame::request(1, ControlMessage::GetRules), Some("req"));

    let mut next_push = 10_000_u64;
    let mut gen_push = || {
        let id = next_push;
        next_push += 2;
        id
    };

    let (ctrl, _) = queue.pop_next_with(&mut gen_push).unwrap();
    assert_eq!(ctrl.header.priority, FramePriority::Control);
    let (norm, waiters) = queue.pop_next_with(&mut gen_push).unwrap();
    assert_eq!((norm.header.priority, waiters), (FramePriority::Normal, vec!["req"]));

    // 进入 Stream 分支后优先发出 dropped_logs 汇总日志（正偶数 stream_id）。
    let (drop_warn, _) = queue.pop_next_with(&mut gen_push).unwrap();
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
    while let Some((frame, _)) = queue.pop_next_with(&mut gen_push) {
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

#[test]
fn dropped_logs_drains_even_when_all_other_streams_are_empty_and_round_robins() {
    let mut queue: PrioritySendQueue<()> = PrioritySendQueue::new();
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

    // 仅注入 Rules + Log + Memory 验证多流轮询公平性。
    let mut fair_queue: PrioritySendQueue<()> = PrioritySendQueue::new();
    fair_queue.push_frame(
        IpcFrame::chunk(1, FLAG_END_STREAM, ControlMessage::RulesChunk { rules: vec![sample_rule(0)] }),
        None,
    );
    fair_queue.push_frame(
        IpcFrame::chunk(3, FLAG_END_STREAM, ControlMessage::RulesChunk { rules: vec![sample_rule(1)] }),
        None,
    );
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
    while let Some((frame, _)) = fair_queue.pop_next_with(|| 900) {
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
