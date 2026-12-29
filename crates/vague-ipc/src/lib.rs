mod args;
#[cfg(feature = "client")]
pub mod client;
#[cfg(all(any(feature = "client", feature = "server"), not(feature = "integration-tests")))]
mod endpoint;
#[cfg(feature = "integration-tests")]
#[doc(hidden)]
pub mod endpoint;
mod protocol;
#[cfg(feature = "server")]
pub mod server;

pub use args::{EndpointBasename, NetworkModuleArgs, SessionArgsError, SessionToken, WindowsUserSid};
#[cfg(any(feature = "client", feature = "server"))]
pub use protocol::FramedConnection;
pub use protocol::{
    ConnectionSnapshot, ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode,
    FLAG_END_STREAM, FLAG_PUSH, FRAME_HEADER_LEN, FRAME_VERSION, FrameHeader, FramePriority,
    HANDSHAKE_STREAM_ID, InboundType, IpcError, IpcFrame, MAX_FRAME_LENGTH, NetworkType,
    RuleSnapshotEntry, SnapshotValidationError, SsProxySnapshot, TrackerSnapshot, TrafficSummary,
    decode_frame, encode_frame, encode_rules_chunks, encode_tracker_snapshot_chunks,
};
