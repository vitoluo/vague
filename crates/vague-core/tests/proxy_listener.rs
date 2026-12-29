#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试为独立编译单元，clippy 的 *-in-tests 配置仅豁免 #[cfg(test)] 单元测试"
)]

mod common;

use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicU64, Ordering},
};
use vague_core::{
    ProxyListenerConfig, SsProxyConfig,
    inbound::http_proxy::HttpProxyServer,
    pipeline::CorePipeline,
    routing::{RoutingMode, RoutingPaths},
};

fn build_test_pipeline() -> CorePipeline {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let root = std::env::temp_dir().join(format!(
        "vague-proxy-listener-test-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&root), RoutingMode::Global);
    let _ = pipeline
        .update_ss_proxy(SsProxyConfig::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            "BwcHBwcHBwcHBwcHBwcHBw==",
        ))
        .unwrap();
    pipeline
}

#[tokio::test(flavor = "current_thread")]
async fn failed_listener_bind_releases_tcp_binding() {
    let _listener_lock = common::listener_test_lock().lock().await;

    let tcp_reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_port = tcp_reservation.local_addr().unwrap().port();
    let tcp_settings = ProxyListenerConfig {
        allow_lan: false,
        bind_address: "127.0.0.1".to_string(),
        port: tcp_port,
    };
    let pipeline = build_test_pipeline();
    assert!(
        HttpProxyServer::start(tcp_settings.clone(), pipeline.clone())
            .await
            .is_err()
    );
    drop(tcp_reservation);

    let mut server = HttpProxyServer::start(tcp_settings.clone(), pipeline.clone())
        .await
        .expect("释放端口后应可重新启动 HTTP 代理监听");
    server.stop_and_wait().await;

    let mut restarted = HttpProxyServer::start(tcp_settings, pipeline.clone())
        .await
        .expect("stop_and_wait 后应立即释放端口以允许重建监听");
    restarted.stop_and_wait().await;
    pipeline.shutdown().await;
}
