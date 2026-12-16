mod actions;
mod lifecycle;
mod module_mgr;
mod proxy_ops;
mod reconcile;
mod recovery;
mod session;
mod types;

pub use actions::{copy_proxy_env, set_mode, toggle_system_proxy, toggle_tun};
pub(crate) use actions::{
    TunSettingsApplyResult, apply_tun_settings, close_all_connections, close_connection,
    get_rules, reload_probe_config,
};
pub use lifecycle::start_lifecycle;
pub(crate) use proxy_ops::{clear_system_proxy_async, proxy_endpoint_from_settings};
pub use proxy_ops::{apply_proxy_settings, clear_system_proxy, set_block_quic_proxy};
pub(crate) use session::{
    helper_memory_bytes, subscribe_tracker_events, tracker_connections_rx,
};
pub use types::Terminal;
#[cfg(test)]
pub(crate) use types::{ProxyEndpoint, ProxyPorts};
pub(crate) use types::{
    TUN_DEVICE_NAME_CONFLICT_MESSAGE, TrackerEvent, outbound_mode_str, proxy_address,
    system_proxy_active, tun_proxy_active,
};

#[cfg(test)]
#[path = "../business_test/mod.rs"]
mod tests;
