//! 原生系统 DNS 接口。

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{MacosSystemDns, MacosSystemDnsConfig, flush_cache};
