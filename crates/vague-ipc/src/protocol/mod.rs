mod codec;
mod dto;
mod message;
#[cfg(any(feature = "client", feature = "server"))]
mod queue;
mod snapshot;
#[cfg(any(feature = "client", feature = "server"))]
mod transport;
mod types;

#[cfg(test)]
use codec::{encode_frame_with_limit, varint_usize_len};
#[cfg(test)]
pub(crate) use codec::serialized_size;
#[cfg(feature = "client")]
pub(crate) use codec::encoded_apply_snapshot_len;
pub use codec::{
    decode_frame, encode_frame, encode_rules_chunks, encode_tracker_snapshot_chunks,
};
#[cfg(test)]
pub(crate) use codec::{encode_rules_chunks_with_limit, encode_tracker_snapshot_chunks_with_limit};
pub use dto::{
    ConnectionSnapshot, InboundType, NetworkType, RuleSnapshotEntry, TrackerSnapshot,
    TrafficSummary,
};
pub use message::ControlMessage;
#[cfg(feature = "client")]
pub(crate) use queue::ClientSendQueue;
#[cfg(feature = "server")]
pub(crate) use queue::ServerSendQueue;
pub use snapshot::{DataPlaneSnapshot, SnapshotValidationError, SsProxySnapshot};
#[cfg(any(feature = "client", feature = "server"))]
pub use transport::FramedConnection;
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) use transport::{FramedReader, FramedWriter, receive_split, send_split};
#[cfg(all(test, any(feature = "client", feature = "server")))]
use types::map_transport_error;
pub use types::{
    DataPlaneState, ErrorCode, FLAG_END_STREAM, FLAG_PUSH, FRAME_HEADER_LEN, FRAME_VERSION,
    FrameHeader, FramePriority, HANDSHAKE_STREAM_ID, IpcError, IpcFrame, MAX_FRAME_LENGTH,
};

#[cfg(test)]
#[path = "protocol_test/mod.rs"]
mod tests;
