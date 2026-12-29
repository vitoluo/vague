use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(windows)]
use tokio::sync::mpsc;
use vague_ipc::client::ShutdownOutcome;
#[cfg(windows)]
use vague_ipc::NetworkModuleArgs;
use vague_ipc::{DataPlaneSnapshot, DataPlaneState, IpcError, SsProxySnapshot};
#[cfg(windows)]
use vague_rule::RoutingMode;
#[cfg(windows)]
use crate::config::proxy_config;
use crate::config::proxy_config::ProxySettings;
use crate::clash::ruleset;
#[cfg(windows)]
use crate::event::CoreState;
pub(super) use crate::network::http::set_active_http_proxy_addr;

#[cfg(windows)]
pub(super) use super::actions::{
    apply_mode_with_optional_control_seq, close_all_connections, close_connection,
    reload_probe_config, reload_rules,
};
#[cfg(windows)]
pub(super) use super::lifecycle::trigger_ruleset_reload_callback;
pub(super) use super::launch;
pub(super) use super::lifecycle::{should_reload_rules_on_snapshot, stop_ruleset_refresh};
pub(super) use super::proxy_ops::{
    proxy_endpoint_from_settings, proxy_env_command, resolve_active_proxy_socket_addr,
};
pub(super) use super::reconcile::expected_ready_state;
pub(super) use super::recovery::{
    next_ordinary_restart_delay, should_close_system_proxy_on_elevated_exit,
    should_handle_unexpected_exit, should_restart_ordinary_module, shutdown_outcome_warning,
};
#[cfg(windows)]
pub(super) use super::session::{
    SessionHandle, clear_active_session, register_active_session, subscribe_tracker_events,
};
#[cfg(windows)]
pub(super) use super::types::{TrackerEvent, outbound_mode, outbound_mode_str, set_outbound_mode_cached};
#[cfg(windows)]
pub(super) use super::types::business_runtime;
pub(super) use super::types::{
    Lifecycle, NetworkModuleSessionOperationError, ProxyEndpoint, ProxyModes, ProxyPorts, Terminal,
    absolute_utf8_path, active_http_proxy_addr, proxy_address,
    proxy_active_signal, publish_actual_system_proxy, publish_actual_tun, system_proxy_active,
    system_proxy_toggle_target, tun_proxy_active,
};

mod config_ops_test;
mod lifecycle_test;
mod policy_test;
mod session_test;

#[cfg(windows)]
pub(super) fn tmp_business_root(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("vague_business_test_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    dir
}
