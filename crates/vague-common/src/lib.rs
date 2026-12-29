#![forbid(unsafe_code)]

pub mod consts;
pub mod fs;
pub mod log;
pub mod version;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod app_data;
