mod control;
mod dispatch;
mod runner;
mod session;
mod types;

pub(crate) use runner::module_runner_with_data_plane;
#[cfg(windows)]
pub use session::{bind, serve};
#[cfg(unix)]
pub(crate) use session::serve;
pub(crate) use types::{DataPlaneControl, DataPlaneEntry, ModuleFailure, ModuleRunner};
pub use types::Listener;

#[cfg(test)]
#[allow(unused_imports)]
use runner::{apply_proxy_snapshot, run_data_plane_pair_tasks, spawn_geodata_refresh_task, wait_for_shutdown};
#[cfg(test)]
#[allow(unused_imports)]
use session::{cleanup_deadline, serve_bound};
#[cfg(test)]
#[allow(unused_imports)]
use dispatch::{handle_reload_join, handle_snapshot};
#[cfg(test)]
#[allow(unused_imports)]
use types::{
    CANDIDATE_AUTH_TIMEOUT, CoreUnavailableAcks, DataPlaneInputs, EntryReadiness,
    FIRST_SESSION_TIMEOUT, ModuleFuture, NETWORK_MODULE_EXIT_TIMEOUT, PolicySyncState,
    ProxyApplyStatus, ReloadKind, ServerOutbound,
};

#[cfg(test)]
#[path = "server_test/mod.rs"]
pub(crate) mod tests;
