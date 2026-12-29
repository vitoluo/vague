use std::{fmt, io};

use super::message::ControlMessage;

pub const MAX_FRAME_LENGTH: usize = 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 11;
pub const FRAME_VERSION: u8 = 1;
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_PUSH: u8 = 0x02;
pub const HANDSHAKE_STREAM_ID: u64 = 0;

pub(super) const KNOWN_FLAGS_MASK: u8 = FLAG_END_STREAM | FLAG_PUSH;

/// IPC 帧调度优先级（数值越小优先级越高：Control > Normal > Stream）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FramePriority {
    Control = 0,
    Normal = 1,
    Stream = 2,
}

/// 11 字节固定二进制帧头：`[version, flags, reserved(0), stream_id(u64 BE)]`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub flags: u8,
    pub stream_id: u64,
}

impl FrameHeader {
    pub fn new(flags: u8, stream_id: u64) -> Self {
        Self {
            version: FRAME_VERSION,
            flags,
            stream_id,
        }
    }

    pub fn is_end_stream(self) -> bool {
        (self.flags & FLAG_END_STREAM) != 0
    }

    pub fn is_push(self) -> bool {
        (self.flags & FLAG_PUSH) != 0
    }
}

/// 多路复用 IPC 帧；内部承载控制消息，不实现 `Debug` 以防泄露凭据。
pub struct IpcFrame {
    pub header: FrameHeader,
    pub message: ControlMessage,
}

impl IpcFrame {
    /// 构造握手或会话级帧（固定使用 `stream_id = 0` 与 `FLAG_END_STREAM`）。
    pub fn handshake(message: ControlMessage) -> Self {
        Self {
            header: FrameHeader::new(FLAG_END_STREAM, HANDSHAKE_STREAM_ID),
            message,
        }
    }

    /// 构造客户端请求帧（单帧结束流）。
    pub fn request(stream_id: u64, message: ControlMessage) -> Self {
        Self {
            header: FrameHeader::new(FLAG_END_STREAM, stream_id),
            message,
        }
    }

    /// 构造服务端应答帧（沿用请求 `stream_id`，单帧结束流）。
    pub fn response(stream_id: u64, message: ControlMessage) -> Self {
        Self {
            header: FrameHeader::new(FLAG_END_STREAM, stream_id),
            message,
        }
    }

    /// 构造服务端主动推送单帧（带 `FLAG_PUSH | FLAG_END_STREAM`）。
    pub fn push(stream_id: u64, message: ControlMessage) -> Self {
        Self {
            header: FrameHeader::new(FLAG_PUSH | FLAG_END_STREAM, stream_id),
            message,
        }
    }

    /// 构造流式分片帧（由调用方指定分片标志位）。
    pub fn chunk(stream_id: u64, flags: u8, message: ControlMessage) -> Self {
        Self {
            header: FrameHeader::new(flags, stream_id),
            message,
        }
    }
}

#[derive(Clone, Copy, Debug, serde::Deserialize, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DataPlaneState {
    Stopped,
    Starting,
    Running,
    Failed,
}

#[derive(Clone, Copy, Debug, serde::Deserialize, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidMessage,
    InvalidConfiguration,
    AuthenticationFailed,
    InitializationFailed,
    TunDeviceNameConflict,
    ShutdownFailed,
    ProxyListenerFailed,
    ProxyPortInUse,
    ReloadRulesFailed,
    PipelineUnavailable,
    ReloadProbeConfigFailed,
    ReloadProxyConfigFailed,
    ReloadGeoDataFailed,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidMessage => "控制消息无效",
            Self::InvalidConfiguration => "运行配置无效",
            Self::AuthenticationFailed => "控制会话认证失败",
            Self::InitializationFailed => "数据面初始化失败",
            Self::TunDeviceNameConflict => "TUN同名网卡无法接管",
            Self::ShutdownFailed => "数据面回收失败",
            Self::ProxyListenerFailed => "系统代理入口应用失败",
            Self::ProxyPortInUse => "系统代理端口已被占用",
            Self::ReloadRulesFailed => "路由规则重载失败",
            Self::PipelineUnavailable => "核心管线尚未就绪",
            Self::ReloadProbeConfigFailed => "探测配置重载失败",
            Self::ReloadProxyConfigFailed => "代理配置重载失败",
            Self::ReloadGeoDataFailed => "GeoData 重载失败",
        };
        formatter.write_str(message)
    }
}

#[cfg(any(feature = "client", feature = "server"))]
pub(super) fn map_transport_error(error: io::Error) -> IpcError {
    if error.kind() == io::ErrorKind::Other && error.to_string() == "bytes remaining on stream" {
        return IpcError::PeerDisconnected;
    }
    match error.kind() {
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NotConnected
        | io::ErrorKind::UnexpectedEof => IpcError::PeerDisconnected,
        _ => IpcError::EndpointUnavailable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcError {
    InvalidEndpoint,
    RuntimeDirectoryUnavailable,
    UnsafeRuntimeDirectory,
    EndpointUnavailable,
    EndpointConnectFailed {
        kind: io::ErrorKind,
        raw_os_error: Option<i32>,
    },
    PeerDisconnected,
    PermissionConfigurationFailed,
    FrameTooLarge,
    InvalidSnapshot,
    InvalidFrame,
    InvalidMessage,
    EncodeFailed,
    AuthenticationFailed,
    DeadlineExceeded,
    RemoteError(ErrorCode),
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::EndpointConnectFailed {
            raw_os_error: Some(code),
            ..
        } = self
        {
            return write!(formatter, "本地端点操作失败（OS 错误码 {code}）");
        }
        let message = match self {
            Self::InvalidEndpoint => "本地端点参数无效",
            Self::RuntimeDirectoryUnavailable => "标准运行目录不可用",
            Self::UnsafeRuntimeDirectory => "标准运行目录权限不安全",
            Self::EndpointUnavailable | Self::EndpointConnectFailed { .. } => "本地端点操作失败",
            Self::PeerDisconnected => "当前已认证控制会话已断开",
            Self::PermissionConfigurationFailed => "本地端点权限配置失败",
            Self::FrameTooLarge => "控制帧超过 1 MiB 限制",
            Self::InvalidSnapshot => "网络模块拒绝了无效运行配置快照",
            Self::InvalidFrame => "控制帧格式无效",
            Self::InvalidMessage => "控制消息格式无效",
            Self::EncodeFailed => "控制消息编码失败",
            Self::AuthenticationFailed => "网络模块控制会话认证失败",
            Self::DeadlineExceeded => "网络模块自身清理期限已到",
            Self::RemoteError(ErrorCode::TunDeviceNameConflict) => {
                "存在同名网卡，请修改TUN设备名后再试"
            }
            Self::RemoteError(ErrorCode::ProxyPortInUse) => {
                "系统代理端口已被占用，请修改代理端口后再试"
            }
            Self::RemoteError(code) => return code.fmt(formatter),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for IpcError {}
