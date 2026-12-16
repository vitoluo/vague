use super::*;
use crate::routing::{RoutingMode, RoutingPaths};
use crate::tun_flow::{SsProxyConfig, TunSessionId};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::{sync::oneshot, time::timeout};

fn test_pipeline(tag: &str) -> (CorePipeline, std::path::PathBuf) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vague_flow_rt_{tag}_{ts}"));
    fs::create_dir_all(&dir).unwrap();
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    (pipeline, dir)
}

#[test]
fn core_failure_clears_ss_input() {
    let control = TunCoreFlowControl::new(test_ss(8388));

    control.mark_unavailable();

    let input = control.input.borrow();
    assert!(input.ss_proxy.is_none());
}

#[tokio::test]
async fn unavailable_ack_waits_for_tun_scope_stop_confirmation() {
    let control = TunCoreFlowControl::new(test_ss(8388));
    control.ready.send_replace(true);
    let revision = control.mark_unavailable();

    assert!(
        timeout(
            std::time::Duration::from_millis(20),
            control.wait_unavailable(revision)
        )
        .await
        .is_err()
    );

    control.signal_input_applied(revision);
    assert!(control.wait_unavailable(revision).await.is_ok());
}

#[tokio::test]
async fn core_publish_replaces_the_ss_endpoint_and_applies_to_pipeline() {
    let (pipeline, dir) = test_pipeline("publish");
    let control = TunCoreFlowControl::new(test_ss(8388));
    let endpoint: std::net::SocketAddr = "127.0.0.1:9393".parse().unwrap();

    control.publish(SsProxyConfig::new(endpoint, "current-password"));
    let input = control.input.borrow().clone();
    assert_eq!(input.ss_proxy.as_ref().unwrap().endpoint(), endpoint);

    apply_core_input(&pipeline, &input).unwrap();
    assert_eq!(
        pipeline.ss_outbound().unwrap().config().endpoint(),
        endpoint
    );

    let mut unavailable = input;
    unavailable.ss_proxy = None;
    apply_core_input(&pipeline, &unavailable).unwrap();
    assert!(pipeline.ss_outbound().is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn core_control_waits_until_runtime_signals_ready() {
    let control = TunCoreFlowControl::new(test_ss(8388));
    let waiter = {
        let control = control.clone();
        tokio::spawn(async move { control.wait_ready().await })
    };

    control.signal_ready();

    timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

fn test_ss(port: u16) -> SsProxyConfig {
    SsProxyConfig::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        "test-password",
    )
}

#[test]
fn stopping_session_rejects_subsequent_tcp_accepts() {
    let (stop, receiver) = watch::channel(false);
    let session = TunSessionContext::new(TunSessionId::test_id(39), receiver);
    assert!(accepts_new_flows(&session));

    stop.send_replace(true);

    assert!(!accepts_new_flows(&session));
}

#[tokio::test]
async fn service_stop_signals_udp_and_aborts_tcp_handlers_without_joining() {
    let (pipeline, dir) = test_pipeline("stop");
    let (stop_sender, stop_receiver) = watch::channel(false);
    let accepting_session =
        TunSessionContext::new(TunSessionId::test_id(40), stop_receiver.clone());
    let mut udp_session = accepting_session.clone();
    let (udp_stopped_sender, udp_stopped_receiver) = oneshot::channel();
    let udp_task = tokio::spawn(async move {
        udp_session.stopped().await;
        let _ = udp_stopped_sender.send(());
        Ok::<(), io::Error>(())
    });

    let mut tcp_tasks = JoinSet::new();
    tcp_tasks.spawn(std::future::pending::<()>());

    pipeline.update_ss_proxy(test_ss(8388)).unwrap();
    let ss_before = pipeline.ss_outbound().unwrap();
    stop_flows(
        &stop_sender,
        &pipeline,
        udp_task,
        false,
        &mut tcp_tasks,
        None,
    )
    .unwrap();

    assert!(!accepts_new_flows(&accepting_session));
    // 停止单个 TUN 运行时不误停共享 CorePipeline 的 SS 出站。
    assert!(!ss_before.is_stopped());
    assert!(!tcp_tasks.is_empty());
    timeout(std::time::Duration::from_secs(1), udp_stopped_receiver)
        .await
        .expect("UDP 停止信号未被处理")
        .expect("UDP 处理任务未确认停止");

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
