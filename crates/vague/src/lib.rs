#![cfg(feature = "integration-tests")]
#![doc(hidden)]

pub mod app {
    pub mod config {
        pub use crate::app_config::*;
    }
    pub(crate) mod config_migration {
        pub(crate) use crate::app_config_migration::*;
    }
    pub(crate) mod crypto {
        pub(crate) use crate::app_crypto::*;
    }
    pub(crate) mod probe_config {
        pub(crate) use crate::app_probe_config::*;
    }
}

#[path = "app/config.rs"]
#[allow(dead_code)]
mod app_config;
#[path = "app/config_migration.rs"]
#[allow(dead_code)]
mod app_config_migration;
#[path = "app/crypto.rs"]
#[allow(dead_code)]
mod app_crypto;
#[path = "app/probe_config.rs"]
#[allow(dead_code)]
mod app_probe_config;
#[path = "clash/mod.rs"]
#[allow(dead_code)]
mod clash_impl;
#[allow(dead_code)]
mod consts;
#[allow(dead_code)]
mod event;
#[allow(dead_code)]
mod network;
#[path = "runtime.rs"]
#[allow(dead_code)]
mod runtime_impl;

pub mod clash {
    pub mod core {
        pub(crate) use crate::clash_impl::core::is_revision_current;
        pub use crate::clash_impl::core::{ControllerSnapshot, CoreError, get_controller_snapshot};
        pub mod test_harness {
            pub use crate::clash_impl::core::test_harness::forwarding::{
                TestForwardingLease, wait_for_ss_client_stop,
            };
            pub use crate::clash_impl::core::test_harness::*;
        }
    }

    pub mod stream {
        pub mod test_harness {
            pub use crate::clash_impl::stream::test_harness::*;
        }

        pub(crate) use crate::clash_impl::stream::{
            reset, reset_generation, reset_revision, start,
        };
    }
}

pub mod runtime {
    pub(crate) use crate::runtime_impl::spawn_blocking;
    pub use crate::runtime_impl::{block, spawn_task};
}

pub(crate) use vague_common::log;
pub use vague_core as core;
