mod actions;
pub(crate) mod bootstrap;
mod geodata;
mod launch;
mod lifecycle;
mod metrics;
mod module_mgr;
mod proxy_ops;
mod reconcile;
mod recovery;
mod session;
pub mod source;
mod types;

pub use actions::{copy_proxy_env, set_mode, toggle_system_proxy, toggle_tun};
pub(crate) use actions::{
    close_all_connections, close_connection, format_proxy_reload_error, get_rules,
    reload_clash_config, reload_probe_config, reload_proxy_config,
};
pub(crate) use geodata::notify_geodata_config_changed;
pub use lifecycle::start_lifecycle;
pub(crate) use metrics::sample_client_memory_blocking;
pub(crate) use proxy_ops::{
    clear_system_proxy_async, proxy_endpoint_from_settings, refresh_system_proxy_if_active,
};
pub use proxy_ops::clear_system_proxy;
pub(crate) use session::subscribe_tracker_events;
pub use types::Terminal;
pub(crate) use types::{
    TUN_DEVICE_NAME_CONFLICT_MESSAGE, TrackerEvent, outbound_mode_str, proxy_address,
    system_proxy_active, tun_proxy_active,
};

#[cfg(test)]
#[path = "service_test/mod.rs"]
mod tests;
