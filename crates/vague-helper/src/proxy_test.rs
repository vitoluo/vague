use super::{SystemProxyListener, SystemProxyReadiness};
use crate::{DataPlaneSnapshot, ProxyListenerSnapshot, SsProxySnapshot, TunRuntimeSnapshot};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[path = "../tests/common/mod.rs"]
mod common;

mod harness {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum TestSystemProxyReadiness {
        Disabled,
        Starting,
        Running,
        CoreUnavailable,
        Closed,
    }

    impl From<SystemProxyReadiness> for TestSystemProxyReadiness {
        fn from(value: SystemProxyReadiness) -> Self {
            match value {
                SystemProxyReadiness::Disabled => Self::Disabled,
                SystemProxyReadiness::Starting => Self::Starting,
                SystemProxyReadiness::Running => Self::Running,
                SystemProxyReadiness::CoreUnavailable => Self::CoreUnavailable,
                SystemProxyReadiness::Closed => Self::Closed,
            }
        }
    }

    pub struct TestSystemProxyListener(SystemProxyListener);

    impl Default for TestSystemProxyListener {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TestSystemProxyListener {
        pub fn new() -> Self {
            Self(SystemProxyListener::new())
        }

        pub async fn apply_snapshot(
            &mut self,
            snapshot: &DataPlaneSnapshot,
        ) -> io::Result<TestSystemProxyReadiness> {
            self.0.apply_snapshot(snapshot).await.map(Into::into)
        }

        pub fn core_unavailable(&mut self) -> TestSystemProxyReadiness {
            self.0.core_unavailable().into()
        }

        pub fn shutdown(&mut self) {
            self.0.shutdown();
        }

        pub fn readiness(&self) -> TestSystemProxyReadiness {
            self.0.readiness().into()
        }

        pub fn active_port(&self) -> Option<u16> {
            self.0
                .active
                .as_ref()
                .map(|active| active.input.listener.port)
        }
    }
}

use harness::{TestSystemProxyListener, TestSystemProxyReadiness};

fn proxy_snapshot(enabled: bool, port: u16) -> DataPlaneSnapshot {
    let executable = std::env::current_exe()
        .expect("测试程序路径可用")
        .to_string_lossy()
        .into_owned();
    DataPlaneSnapshot {
        system_proxy: ProxyListenerSnapshot {
            enabled,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port,
        },
        tun: TunRuntimeSnapshot {
            enabled: false,
            device: "test-tun".to_owned(),
            mtu: 1500,
            exclude_addresses: Vec::new(),
        },
        ss_proxy: SsProxySnapshot {
            endpoint: SocketAddr::from(([127, 0, 0, 1], 8388)),
            password: "test-secret".to_owned(),
            user_psks: std::collections::BTreeMap::from([(
                "GLOBAL".to_owned(),
                "global-secret".to_owned(),
            )]),
        },
        clash_executable: executable,
        routing_mode: vague_core::routing::RoutingMode::Rule,
        block_quic_proxy: true,
        probe_group_name: None,
    }
}

#[tokio::test]
async fn disabled_proxy_is_ready_without_binding_and_shutdown_is_final() {
    let executable = std::env::current_exe()
        .expect("测试程序路径可用")
        .to_string_lossy()
        .into_owned();
    let snapshot = DataPlaneSnapshot {
        system_proxy: ProxyListenerSnapshot {
            enabled: false,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port: 7890,
        },
        tun: TunRuntimeSnapshot {
            enabled: false,
            device: "test-tun".to_owned(),
            mtu: 1500,
            exclude_addresses: Vec::new(),
        },
        ss_proxy: SsProxySnapshot {
            endpoint: SocketAddr::from(([127, 0, 0, 1], 8388)),
            password: "test-secret".to_owned(),
            user_psks: std::collections::BTreeMap::from([(
                "GLOBAL".to_owned(),
                "global-secret".to_owned(),
            )]),
        },
        clash_executable: executable,
        routing_mode: vague_core::routing::RoutingMode::Rule,
        block_quic_proxy: true,
        probe_group_name: None,
    };

    let mut listener = SystemProxyListener::new();
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        SystemProxyReadiness::Disabled
    );
    assert!(listener.is_ready());
    assert_eq!(listener.core_unavailable(), SystemProxyReadiness::Disabled);
    listener.shutdown();
    assert_eq!(listener.readiness(), SystemProxyReadiness::Closed);
    assert!(listener.apply_snapshot(&snapshot).await.is_err());
}

#[tokio::test]
async fn proxy_core_failure_recovers_after_new_snapshot() {
    let _lock = common::listener_test_lock().lock().await;
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);

    let mut listener = TestSystemProxyListener::new();
    let mut snapshot = proxy_snapshot(true, port);
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        TestSystemProxyReadiness::Running
    );
    let mut connection = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(
        listener.core_unavailable(),
        TestSystemProxyReadiness::CoreUnavailable
    );
    let mut buffer = [0_u8; 1];
    assert!(timeout(Duration::from_secs(1), connection.read(&mut buffer)).await.is_ok());

    snapshot.ss_proxy.password = "recovered-secret".to_owned();
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        TestSystemProxyReadiness::Running
    );
    listener.shutdown();
    assert_eq!(listener.readiness(), TestSystemProxyReadiness::Closed);
}

#[tokio::test]
async fn proxy_bind_conflict_preserves_existing_listener() {
    let _lock = common::listener_test_lock().lock().await;
    let old_reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = old_reservation.local_addr().unwrap().port();
    let occupied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied_listener.local_addr().unwrap().port();
    drop(old_reservation);

    let mut conflict_listener = TestSystemProxyListener::new();
    assert_eq!(
        conflict_listener.apply_snapshot(&proxy_snapshot(true, old_port)).await.unwrap(),
        TestSystemProxyReadiness::Running
    );
    let error = conflict_listener
        .apply_snapshot(&proxy_snapshot(true, occupied_port))
        .await
        .expect_err("冲突端口必须拒绝替换");
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(error.to_string().contains("绑定"));
    assert_eq!(conflict_listener.readiness(), TestSystemProxyReadiness::Running);
    assert_eq!(conflict_listener.active_port(), Some(old_port));
    assert!(TcpStream::connect(("127.0.0.1", old_port)).await.is_ok());
    conflict_listener.shutdown();
}

#[tokio::test]
async fn user_psks_change_rebuilds_system_proxy_listener() {
    let _lock = common::listener_test_lock().lock().await;
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);

    let mut listener = SystemProxyListener::new();
    let mut snapshot = proxy_snapshot(true, port);
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        SystemProxyReadiness::Running
    );
    let initial_active = listener.active.as_ref().unwrap().input.ss.clone();

    // 相同快照复用原监听器；user_psks 变更触发重建。
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        SystemProxyReadiness::Running
    );
    assert!(listener.active.as_ref().unwrap().input.ss == initial_active);

    snapshot
        .ss_proxy
        .user_psks
        .insert("ProxyA".to_owned(), "proxy-a-secret".to_owned());
    assert_eq!(
        listener.apply_snapshot(&snapshot).await.unwrap(),
        SystemProxyReadiness::Running
    );
    let rebuilt = listener.active.as_ref().unwrap().input.ss.clone();
    assert!(rebuilt != initial_active);
    assert_eq!(rebuilt.user_psk("ProxyA"), Some("proxy-a-secret"));

    listener.shutdown();
}
