use super::{LOG_CHANNEL_CAPACITY, LOGS_PATH, MemoryUpdate, update_memory};
use std::sync::atomic::Ordering;
use std::time::Duration;

#[test]
fn log_channel_applies_backpressure_at_one_pending_item() {
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    let update = super::LogUpdate {
        core_generation: 0,
        config_version: 0,
        line: super::LogLine {
            time: "08:00:01".to_string(),
            level: "debug".to_string(),
            message: "日志".to_string(),
        },
    };
    sender.try_send(update.clone()).unwrap();
    assert!(matches!(
        sender.try_send(update),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_))
    ));
}

#[test]
fn log_channel_has_fixed_capacity_64() {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(LOG_CHANNEL_CAPACITY);
    for sequence in 1..=LOG_CHANNEL_CAPACITY {
        sender
            .try_send(super::LogUpdate {
                core_generation: 0,
                config_version: 0,
                line: super::LogLine {
                    time: format!("08:00:{sequence:02}"),
                    level: "debug".to_string(),
                    message: sequence.to_string(),
                },
            })
            .unwrap();
    }
    assert!(matches!(
        sender.try_send(super::LogUpdate {
            core_generation: 0,
            config_version: 0,
            line: super::LogLine {
                time: "08:01:05".to_string(),
                level: "debug".to_string(),
                message: "overflow".to_string(),
            },
        }),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_))
    ));
    assert_eq!(receiver.try_recv().unwrap().line.message, "1");
    assert!(receiver.try_recv().is_ok());
}

#[test]
fn structured_log_stream_uses_expected_queries() {
    assert_eq!(LOGS_PATH, "/logs?level=debug&format=structured");
}

fn publish_test_core(port: u16) -> super::super::core::ControllerSnapshot {
    let snapshot = super::super::core::ControllerSnapshot::test_fixture(port, "stream-test-secret");
    super::super::core::tests::publish_test_snapshot(&snapshot).unwrap();
    crate::event::publish_core_state(true, snapshot.core_generation(), snapshot.config_version());
    snapshot
}

fn clear_test_core(generation: u64) {
    super::super::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, generation.wrapping_add(1), 0);
}

#[test]
fn log_channel_passes_through_clash_log_messages_unmodified() {
    let raw_message = "原始 Clash 日志 message token=abc secret=xyz";
    let line: super::LogLine = serde_json::from_value(serde_json::json!({
        "time": "08:00:01",
        "level": "debug",
        "message": raw_message,
    }))
    .expect("合法结构化日志应解析成功");

    let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
    let received = crate::runtime::block(async {
        sender
            .send(super::LogUpdate {
                core_generation: 32,
                config_version: 2,
                line,
            })
            .await
            .unwrap();
        receiver.recv().await.unwrap()
    });

    assert_eq!((received.core_generation, received.config_version), (32, 2));
    assert_eq!(received.line.message, raw_message);
    assert!(!received.line.message.contains("[已隐藏]"));
}

#[test]
fn stale_memory_update_cannot_replace_current_snapshot() {
    let _lock = super::super::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let snapshot = publish_test_core(20459);
    let generation = snapshot.core_generation();
    super::STREAM_GENERATION.store(generation, Ordering::Release);
    super::STREAM_CONFIG_VERSION.store(snapshot.config_version(), Ordering::Release);
    super::STARTED.store(true, Ordering::Release);
    let current = MemoryUpdate {
        core_generation: generation,
        config_version: snapshot.config_version(),
        snapshot: super::MemorySnapshot { inuse: 100 },
    };
    assert!(update_memory(&current).expect("写入当前内存快照失败"));

    let stale = MemoryUpdate {
        core_generation: generation,
        config_version: snapshot.config_version().wrapping_add(1),
        snapshot: super::MemorySnapshot { inuse: 999 },
    };
    assert!(!update_memory(&stale).expect("校验旧内存快照失败"));
    assert_eq!(super::latest_memory().unwrap().unwrap().inuse, 100);
    crate::runtime::block(super::reset()).expect("清理测试内存快照失败");
    clear_test_core(generation);
}

#[test]
fn config_revision_reset_joins_old_streams_and_restarts_with_new_revision() {
    let _lock = super::super::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    crate::runtime::block(super::reset()).expect("预先清理数据流失败");
    let old = publish_test_core(20461);
    let old_revision = (old.core_generation(), old.config_version());
    crate::runtime::block(super::start()).expect("启动旧修订数据流失败");
    assert_eq!(super::stream_revision(), old_revision);
    assert!(crate::runtime::block(async { super::stream_tasks().lock().await.len() }) == 2);
    let old_memory = MemoryUpdate {
        core_generation: old_revision.0,
        config_version: old_revision.1,
        snapshot: super::MemorySnapshot { inuse: 100 },
    };
    assert!(update_memory(&old_memory).unwrap());
    assert_eq!(super::latest_memory().unwrap().unwrap().inuse, 100);

    super::super::core::mark_snapshot_applying(&old).unwrap();
    super::super::core::advance_config_version(&old, old.candidate().clone()).unwrap();
    let new = super::super::core::get_controller_snapshot()
        .unwrap()
        .unwrap();
    let new_revision = (new.core_generation(), new.config_version());
    assert_eq!(old_revision.0, new_revision.0);
    assert_ne!(old_revision.1, new_revision.1);
    assert!(!super::stream_is_current(old_revision));
    assert!(super::latest_memory().unwrap().is_none());
    crate::runtime::block(super::reset_revision(old_revision));
    assert!(crate::runtime::block(async {
        super::stream_tasks().lock().await.is_empty()
    }));

    crate::runtime::block(super::start()).expect("启动新修订数据流失败");
    assert_eq!(super::stream_revision(), new_revision);
    assert!(crate::runtime::block(async { super::stream_tasks().lock().await.len() }) == 2);
    let new_memory = MemoryUpdate {
        core_generation: new_revision.0,
        config_version: new_revision.1,
        snapshot: super::MemorySnapshot { inuse: 300 },
    };
    assert!(update_memory(&new_memory).unwrap());
    assert_eq!(super::latest_memory().unwrap().unwrap().inuse, 300);
    crate::runtime::block(super::reset()).expect("清理新修订数据流失败");
    assert!(super::latest_memory().unwrap().is_none());
    clear_test_core(new_revision.0);
}

#[test]
fn cancelled_stream_reset_retains_join_handles_for_retry() {
    let _lock = super::super::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    crate::runtime::block(super::reset()).expect("预先清理数据流失败");
    let snapshot = publish_test_core(20463);
    crate::runtime::block(super::start()).expect("启动测试数据流失败");

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let release = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    struct ReleaseOnDrop {
        release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        abort: tokio::task::AbortHandle,
    }
    impl ReleaseOnDrop {
        fn release(&self) {
            let (released, wake) = &*self.release;
            *released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            wake.notify_all();
        }
    }
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.abort.abort();
            self.release();
        }
    }
    struct BlockOnDrop {
        reached: std::sync::mpsc::Sender<()>,
        release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl Drop for BlockOnDrop {
        fn drop(&mut self) {
            let _ = self.reached.send(());
            let (released, wake) = &*self.release;
            let mut released = released.lock().unwrap();
            while !*released {
                released = wake.wait(released).unwrap();
            }
        }
    }
    let task_release = release.clone();
    let controlled_task = crate::runtime::spawn_task(async move {
        let _drop_guard = BlockOnDrop {
            reached: reached_tx,
            release: task_release,
        };
        started_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    let release_on_drop = ReleaseOnDrop {
        release: release.clone(),
        abort: controlled_task.abort_handle(),
    };
    crate::runtime::block(async {
        super::stream_tasks().lock().await.push(controlled_task);
    });
    let original_task_ids = crate::runtime::block(async {
        super::stream_tasks()
            .lock()
            .await
            .iter()
            .map(tokio::task::JoinHandle::id)
            .collect::<Vec<_>>()
    });
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("可控流任务未启动");

    let reset_task = crate::runtime::spawn_task(super::reset());
    if reached_rx.recv_timeout(Duration::from_secs(5)).is_err() {
        reset_task.abort();
        let _ = crate::runtime::block(reset_task);
        release_on_drop.release();
        crate::runtime::block(super::reset()).expect("超时后清理数据流失败");
        panic!("reset未到达真实流任务join边界");
    }
    reset_task.abort();
    let reset_result = crate::runtime::block(reset_task);
    assert!(reset_result.is_err_and(|error| error.is_cancelled()));
    assert_eq!(
        crate::runtime::block(async {
            super::stream_tasks()
                .lock()
                .await
                .iter()
                .map(tokio::task::JoinHandle::id)
                .collect::<Vec<_>>()
        }),
        original_task_ids
    );
    release_on_drop.release();

    crate::runtime::block(super::reset()).expect("重试reset未join原流任务");
    assert!(crate::runtime::block(async {
        super::stream_tasks().lock().await.is_empty()
    }));
    assert!(!super::STARTED.load(Ordering::Acquire));
    assert_eq!(super::STREAM_GENERATION.load(Ordering::Acquire), 0);
    clear_test_core(snapshot.core_generation());
}
