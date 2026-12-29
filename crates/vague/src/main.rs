#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![deny(unsafe_code)]

// 应用 crate 根：声明跨页面服务与 gpui-kit 桌面 UI 模块。

mod clash;
mod config;
mod consts;
mod desktop;
mod event;
mod network;
mod runtime;
mod service;
mod single_instance;
mod ui;

use vague_common::log;
use vague_platform as platform;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    Ok(ui::run()?)
}
