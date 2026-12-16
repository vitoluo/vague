mod codec;
mod message;
mod queue;
mod snapshot;
mod transport;
mod types;

#[cfg(test)]
use codec::{encode_frame_with_limit, serialized_size, varint_usize_len};
pub use codec::{
    decode_frame, encode_frame, encode_rules_chunks, encode_tracker_snapshot_chunks,
};
#[cfg(test)]
pub(crate) use codec::{encode_rules_chunks_with_limit, encode_tracker_snapshot_chunks_with_limit};
pub use message::ControlMessage;
pub(crate) use queue::PrioritySendQueue;
pub use snapshot::{
    DataPlaneSnapshot, ProxyListenerSnapshot, SnapshotValidationError, SsProxySnapshot,
    TunRuntimeSnapshot, parse_ip_cidr,
};
pub(crate) use transport::{FramedReader, FramedWriter, receive_split, send_split};
pub use transport::FramedConnection;
#[cfg(test)]
use types::map_transport_error;
pub use types::{
    DataPlaneState, ErrorCode, FLAG_END_STREAM, FLAG_PUSH, FRAME_HEADER_LEN, FRAME_VERSION,
    FrameHeader, FramePriority, HANDSHAKE_STREAM_ID, IpcError, IpcFrame, MAX_FRAME_LENGTH,
    is_client_stream_id, is_push_stream_id,
};

#[cfg(test)]
#[path = "protocol_test/mod.rs"]
mod tests;
