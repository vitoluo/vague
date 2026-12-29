//! 操作系统原生 TUN 设备与网络接口能力。

use std::fmt;
use std::io;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    Identity, Intent, all_interface_addresses, bind_socket_to_interface, create, identity,
    non_session_addresses, prepare, route_interface_index,
};
#[cfg(target_os = "macos")]
pub use macos::{
    Identity, Intent, all_interface_addresses, bind_socket_to_interface, create, identity,
    non_session_addresses, prepare, route_interface_index,
};
#[cfg(target_os = "windows")]
pub use windows::{
    Identity, Intent, all_interface_addresses, bind_socket_to_interface, create, identity,
    non_session_addresses, prepare, route_interface_index,
};

/// 创建 TUN 设备失败原因。
#[derive(Debug)]
pub enum TunCreateError {
    NameConflict {
        error: io::Error,
        guid: Option<u128>,
    },
    Io(io::Error),
}

impl fmt::Display for TunCreateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NameConflict { error, .. } => write!(formatter, "TUN 设备名称冲突：{error}"),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TunCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NameConflict { error, .. } | Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for TunCreateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
