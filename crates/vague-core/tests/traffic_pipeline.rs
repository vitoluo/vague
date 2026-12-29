#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试为独立编译单元，clippy 的 *-in-tests 配置仅豁免 #[cfg(test)] 单元测试"
)]

mod common;

#[path = "traffic_pipeline/support.rs"]
mod support;

#[path = "traffic_pipeline/tun_harness.rs"]
mod tun_harness;

#[path = "traffic_pipeline/http_cases.rs"]
mod http_cases;

#[path = "traffic_pipeline/tun_cases.rs"]
mod tun_cases;

#[path = "traffic_pipeline/reload_probe_cases.rs"]
mod reload_probe_cases;

#[path = "traffic_pipeline/replay_cases.rs"]
mod replay_cases;
