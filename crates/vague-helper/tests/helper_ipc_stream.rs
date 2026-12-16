use std::time::Duration;

use tokio::time::timeout;
#[cfg(unix)]
#[path = "support/endpoint_test_harness.rs"]
mod endpoint_test_harness;
#[cfg(unix)]
use endpoint_test_harness::bind;
#[cfg(windows)]
use vague_helper::bind;
use vague_helper::{
    ControlMessage, IpcFrame, NetworkModuleArgs, ShutdownOutcome, connect,
};

#[tokio::test]
async fn memory_and_log_push_round_trip_and_zero_on_disconnect() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    let long_cn = format!("{}{}", "汉".repeat(3000), "尾");

    let server = tokio::spawn({
        let long_cn = long_cn.clone();
        async move {
            let mut conn = listener.accept().await.unwrap();
            let _ = conn.receive().await.unwrap();
            conn.send(&IpcFrame::handshake(ControlMessage::Ready))
                .await
                .unwrap();

            conn.send(&IpcFrame::push(
                2,
                ControlMessage::Memory {
                    bytes: 42 * 1024 * 1024,
                },
            ))
            .await
            .unwrap();
            conn.send(&IpcFrame::push(
                4,
                ControlMessage::Log {
                    time: "2026-12-16 22:00:00.000".to_owned(),
                    level: "DEBUG".to_owned(),
                    message: long_cn,
                },
            ))
            .await
            .unwrap();

            let req = conn.receive().await.unwrap().unwrap();
            assert!(matches!(req.message, ControlMessage::Shutdown));
            conn.send(&IpcFrame::response(
                req.header.stream_id,
                ControlMessage::Complete,
            ))
            .await
            .unwrap();
        }
    });

    let session = connect(&args).await.unwrap();
    let mut log_rx = session.subscribe_logs();

    let log_line = timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .expect("应在超时前收到推送日志")
        .unwrap();
    assert_eq!(log_line.time, "2026-12-16 22:00:00.000");
    assert_eq!(log_line.level, "DEBUG");
    assert_eq!(log_line.message, long_cn);

    let mem = timeout(Duration::from_secs(1), async {
        loop {
            let bytes = session.helper_memory_bytes();
            if bytes > 0 {
                return bytes;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("应在超时前更新远端内存");
    assert_eq!(mem, 42 * 1024 * 1024);

    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();

    timeout(Duration::from_secs(1), async {
        while session.helper_memory_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("会话断开后远端内存应清零");
}
