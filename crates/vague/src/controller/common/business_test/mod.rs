use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(windows)]
use tokio::sync::mpsc;
use vague_core::routing::RoutingMode;

use crate::app::config::{self, ProxySettings};
use crate::clash::ruleset;
#[cfg(windows)]
use crate::event::CoreState;
#[cfg(windows)]
use crate::helper::NetworkModuleArgs;
use crate::helper::{
    self, DataPlaneSnapshot, DataPlaneState, IpcError, ProxyListenerSnapshot, ShutdownOutcome,
    SsProxySnapshot, TunRuntimeSnapshot,
};
pub(super) use crate::network::http::set_active_http_proxy_addr;

#[cfg(windows)]
pub(super) use super::actions::{
    apply_mode_with_control, apply_mode_with_control_seq, close_all_connections, close_connection,
    reload_probe_config, reload_rules,
};
#[cfg(windows)]
pub(super) use super::lifecycle::trigger_ruleset_reload_callback;
pub(super) use super::lifecycle::{should_reload_rules_on_snapshot, stop_ruleset_refresh};
pub(super) use super::module_mgr::launch_error_confirms_no_network_module;
#[cfg(windows)]
pub(super) use super::proxy_ops::sync_block_quic_proxy_with_control;
pub(super) use super::proxy_ops::{
    apply_proxy_settings, proxy_endpoint_from_settings, proxy_env_command,
    resolve_active_proxy_socket_addr, set_block_quic_proxy,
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
pub(super) use super::types::{OUTBOUND_MODE, OUTBOUND_MODE_SEQ, TrackerEvent, outbound_mode, outbound_mode_str};
pub(super) use super::types::{
    BLOCK_QUIC_PROXY_SEQ, BLOCK_QUIC_PROXY_TARGET, LIFECYCLE, Lifecycle,
    NetworkModuleSessionOperationError, ProxyEndpoint, ProxyModes, ProxyPorts, Terminal,
    absolute_utf8_path, active_http_proxy_addr, effective_block_quic_proxy, proxy_address,
    proxy_active_signal, publish_actual_system_proxy, publish_actual_tun,
    reset_block_quic_proxy_state_for_test, system_proxy_active, system_proxy_toggle_target,
    tun_proxy_active,
};

mod config_ops_test;
mod lifecycle_test;
mod policy_test;
mod session_test;

pub(super) fn tmp_business_root(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("vague_business_test_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    dir
}

pub(super) fn ensure_test_lifecycle(root: PathBuf) {
    LIFECYCLE.get_or_init(|| {
        tokio::sync::Mutex::new(Lifecycle {
            root,
            current: None,
            ordinary_restart_attempts: 0,
            last_applied_revision: None,
            ruleset_refresh: ruleset::RefreshTaskGroup::empty(),
            ruleset_generation: Arc::new(AtomicU64::new(0)),
            ruleset_commit_lock: Arc::new(Mutex::new(())),
            ruleset_revision: None,
        })
    });
}
