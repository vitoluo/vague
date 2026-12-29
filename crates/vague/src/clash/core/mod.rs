mod bootstrap;
mod discovery;
mod guards;
mod lifecycle;
mod process;
mod snapshot;
mod spawn;
mod types;
mod update;

pub use lifecycle::{on_config_changed, restart_core, stop_core};
pub(crate) use lifecycle::{start_core_supervised, stop_core_supervised as stop_core_async};
pub(crate) use snapshot::{
    current_probe_group_name, is_revision_current, subscribe_runtime_snapshot_events,
};
#[cfg(test)]
pub(crate) use snapshot::{
    advance_config_version, mark_snapshot_applying, publish_runtime_snapshot,
};
pub use snapshot::get_controller_snapshot;
pub use types::{ControllerSnapshot, CoreError};

#[cfg(test)]
#[path = "tests_mod.rs"]
pub(crate) mod tests;
