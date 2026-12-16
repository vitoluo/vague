// 应用模块入口，集中声明应用启动、回调、上下文和配置子模块。
#![allow(clippy::module_inception)]

mod app;
mod app_bindings;
mod app_context;
pub(crate) mod config;
pub(crate) mod config_migration;
pub(crate) mod crypto;
pub(crate) mod probe_config;
mod single_instance;

pub(crate) use app::run;
pub(crate) use app_bindings::apply_theme_to_window;
pub(crate) use single_instance::reveal_and_focus_window;
