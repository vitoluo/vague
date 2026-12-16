mod bootstrap;
mod discovery;
mod guards;
mod lifecycle;
mod process;
mod snapshot;
mod spawn;
mod types;
mod update;

#[allow(unused_imports)]
pub use discovery::find_core;
#[allow(unused_imports)]
pub use lifecycle::{on_config_changed, restart_core, stop_core};
#[allow(unused_imports)]
pub(crate) use lifecycle::{start_core_supervised, stop_core_supervised as stop_core_async};
#[allow(unused_imports)]
pub(crate) use snapshot::{
    advance_config_version, current_probe_group_name, is_ready, is_revision_current,
    lock_operation, mark_snapshot_applying, operation_mutex, publish_runtime_snapshot,
    subscribe_runtime_snapshot_events,
};
#[allow(unused_imports)]
pub use snapshot::{generation, get_controller_snapshot};
pub use types::{ControllerSnapshot, CoreError};
#[allow(unused_imports)]
pub(crate) use types::{CoreAvailability, CoreIdentity, RuntimeSnapshot};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use crate::app::config;

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use super::config_merge;

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use bootstrap::{
    RuleYamlCommit, await_startup_step, bootstrap_status_error, commit_ready_session,
    wait_for_bootstrap_receipts,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use spawn::run_candidate_with_executable;

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use discovery::{allocate_core_ports, generate_secret, prepare_runtime_candidate};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use guards::{
    ProcessOwner, StartOperation, StartOperationGuard, child_wait_status, revoke_process_owner,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use lifecycle::{
    acquire_lifecycle_operation, clear_start_operation, ensure_not_cancelled,
    reap_abandoned_start_operation, start_core_with_config_locked, stop_core_supervised,
    stop_managed_session,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use process::{
    drain_child_output, mihomo_home_argument, remove_controlled_environment, spawn_process_owner,
    write_bootstrap,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use snapshot::{
    MANAGED_SESSION, OPERATION_ID, START_OPERATION, STOP_EPOCH, advance_generation,
    published_snapshot,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use types::{
    ControllerBindReceipt, ListenerReceipt, MissingBootstrapReceipts, OutputEvent,
    RECEIPT_LINE_LIMIT, SupervisorStatus,
};

#[cfg(any(feature = "integration-tests", test))]
#[allow(unused_imports)]
use update::{
    apply_candidate_update_locked, on_config_changed_supervised, sync_probe_group_selection,
    verify_general_config,
};

#[cfg(feature = "integration-tests")]
#[doc(hidden)]
#[path = "../../../tests/support/core_harness.rs"]
pub mod test_harness;

#[cfg(test)]
#[path = "tests_mod.rs"]
pub(crate) mod tests;
