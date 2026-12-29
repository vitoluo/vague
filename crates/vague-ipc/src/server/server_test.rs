use super::*;
use crate::{ControlMessage, DataPlaneState, IpcFrame};

#[test]
fn outbound_queue_prioritizes_control_over_push_telemetry() {
    let outbound = ServerOutbound::new();
    outbound.push_memory(4096);
    outbound.push_state(DataPlaneState::Running);

    let first = outbound.pop_next().unwrap();
    assert!(matches!(
        first.message,
        ControlMessage::DataPlaneState {
            state: DataPlaneState::Running
        }
    ));
    let second = outbound.pop_next().unwrap();
    assert!(matches!(second.message, ControlMessage::Memory { bytes: 4096 }));
    assert!(outbound.pop_next().is_none());
}

#[test]
fn outbound_enqueue_preserves_frame_stream_id() {
    let outbound = ServerOutbound::new();
    outbound.enqueue(IpcFrame::response(7, ControlMessage::RulesReloaded));
    let frame = outbound.pop_next().unwrap();
    assert_eq!(frame.header.stream_id, 7);
}
