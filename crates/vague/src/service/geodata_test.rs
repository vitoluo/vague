use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use tokio::sync::{Notify, mpsc, watch};
use vague_rule::proxy_config::GeoDataConfig;

use super::*;
use crate::clash::ruleset::FetchFuture;

struct FnFetcher<F>(F);

impl<F, Fut> RuleSetFetcher for FnFetcher<F>
where
    F: Fn(&str) -> Fut + Send + Sync,
    Fut: Future<Output = Result<Vec<u8>>> + Send + 'static,
{
    fn fetch(&self, url: &str) -> FetchFuture {
        Box::pin((self.0)(url))
    }
}

fn fast_policy() -> RefreshPolicy {
    RefreshPolicy {
        immediate_backoffs: [
            Duration::ZERO,
            Duration::from_millis(20),
            Duration::from_millis(40),
        ],
        active_backoffs: [
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(60),
        ],
        coalesce_window: Duration::from_millis(100),
    }
}

fn sample_protobuf_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0a, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_geodata_mgr_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(GEODATA_DIR)).unwrap();
    dir
}

#[test]
fn validate_protobuf_wire_accepts_valid_and_rejects_corrupt_inputs() {
    assert!(validate_protobuf_wire(&sample_protobuf_bytes(b"hello")).is_ok());

    // 涵盖 varint(field 1)、fixed64(field 2)、fixed32(field 3) 与 bytes(field 4)。
    let mut mixed = vec![0x08, 0x96, 0x01];
    mixed.push((2 << 3) | WIRE_TYPE_FIXED64);
    mixed.extend_from_slice(&[0_u8; 8]);
    mixed.push((3 << 3) | WIRE_TYPE_FIXED32);
    mixed.extend_from_slice(&[0_u8; 4]);
    mixed.push((4 << 3) | WIRE_TYPE_BYTES);
    mixed.push(2);
    mixed.extend_from_slice(b"cn");
    assert!(validate_protobuf_wire(&mixed).is_ok());

    let tenth_byte_overflow = [
        0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
    ];
    for bad in [
        &[][..],
        &[0x00][..],                    // field=0
        &[0x0b][..],                    // wire_type=3
        &[0x0c][..],                    // wire_type=4
        &[0x0e][..],                    // wire_type=6
        &[0x0f][..],                    // wire_type=7
        &[0x08][..],                    // truncated varint value
        &[0x0a, 0x05, 0x01, 0x02][..],  // bytes length out of bounds
        &[0x09, 0x01, 0x02][..],        // fixed64 truncated
        &[0x0d, 0x01, 0x02][..],        // fixed32 truncated
        &tenth_byte_overflow[..],       // varint 10th byte > 1
    ] {
        assert!(
            validate_protobuf_wire(bad).is_err(),
            "应当拒绝损坏的 protobuf 字节：{bad:?}"
        );
    }
}

#[test]
fn start_and_apply_from_non_tokio_thread_handle_missing_url_change_interval_and_exit() {
    let dir = temp_root("lifecycle");
    let geodata_dir = dir.join(GEODATA_DIR);
    let geoip_path = geodata_dir.join("geoip.dat");
    let geosite_path = geodata_dir.join("geosite.dat");
    let existing_bytes = sample_protobuf_bytes(b"existing-geoip");
    fs::write(&geoip_path, &existing_bytes).unwrap();

    let fetched_urls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let urls_bg = Arc::clone(&fetched_urls);
    let return_corrupt = Arc::new(AtomicBool::new(false));
    let corrupt_bg = Arc::clone(&return_corrupt);
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |url: &str| {
        urls_bg.lock().unwrap().push(url.to_owned());
        let corrupt = corrupt_bg.load(Ordering::Acquire);
        let url_owned = url.to_owned();
        Box::pin(async move {
            if corrupt {
                Ok(b"\xff\xff".to_vec())
            } else if url_owned.contains("fail") {
                Err(anyhow!("模拟失败"))
            } else {
                Ok(sample_protobuf_bytes(url_owned.as_bytes()))
            }
        })
    }));

    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let batch_tx_bg = batch_tx.clone();
    let (_proxy_tx, proxy_rx) = watch::channel(true);
    let rt_handle = crate::runtime::handle();

    let cfg0 = GeoDataConfig {
        geoip_url: "https://example.com/v1/geoip.dat".to_owned(),
        geosite_url: "https://example.com/v1/geosite.dat".to_owned(),
        update_interval_days: 0,
    };

    // 在非 Tokio 线程中显式传入运行时句柄启动：0 天下仅缺失的 geosite.dat 触发下载。
    let manager = std::thread::spawn({
        let dir = dir.clone();
        let cfg0 = cfg0.clone();
        let fetcher = Arc::clone(&fetcher);
        let rt_handle = rt_handle.clone();
        let proxy_rx = proxy_rx.clone();
        move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let mut mgr = GeoDataManager::new(dir, cfg0, fetcher, fast_policy());
            mgr.start_tasks(&rt_handle, proxy_rx, false, false, move |names, _| {
                let _ = batch_tx_bg.send(names);
            });
            mgr
        }
    })
    .join()
    .unwrap();
    let mut manager = manager;

    let batch1 = rt_handle
        .block_on(async { tokio::time::timeout(Duration::from_secs(2), batch_rx.recv()).await })
        .unwrap()
        .unwrap();
    assert_eq!(batch1, vec!["geosite.dat".to_owned()]);
    assert_eq!(
        fetched_urls.lock().unwrap().clone(),
        vec!["https://example.com/v1/geosite.dat".to_owned()]
    );
    assert_eq!(fs::read(&geoip_path).unwrap(), existing_bytes);

    // URL 变更即使在 0 天且本地文件已存在时，仍须强制重下该文件。
    let cfg_url = GeoDataConfig {
        geoip_url: "https://example.com/v2/geoip.dat".to_owned(),
        geosite_url: cfg0.geosite_url.clone(),
        update_interval_days: 0,
    };
    let tx2 = batch_tx.clone();
    assert!(manager.apply_config(&rt_handle, proxy_rx.clone(), cfg_url.clone(), false, move |names, _| {
        let _ = tx2.send(names);
    }));
    let batch2 = rt_handle
        .block_on(async { tokio::time::timeout(Duration::from_secs(2), batch_rx.recv()).await })
        .unwrap()
        .unwrap();
    assert_eq!(batch2, vec!["geoip.dat".to_owned()]);
    assert_eq!(
        fs::read(&geoip_path).unwrap(),
        sample_protobuf_bytes(b"https://example.com/v2/geoip.dat")
    );

    // 仅修改更新天数（刚落盘的 mtime 为现在）：不立即重下。
    fetched_urls.lock().unwrap().clear();
    let cfg_days = GeoDataConfig {
        update_interval_days: 3,
        ..cfg_url.clone()
    };
    let tx3 = batch_tx.clone();
    assert!(manager.apply_config(&rt_handle, proxy_rx.clone(), cfg_days.clone(), false, move |names, _| {
        let _ = tx3.send(names);
    }));
    rt_handle.block_on(async {
        tokio::time::sleep(Duration::from_millis(80)).await;
    });
    assert!(fetched_urls.lock().unwrap().is_empty());

    // 校验失败时保留本地旧文件且不触发回调。
    let before_corrupt = fs::read(&geosite_path).unwrap();
    return_corrupt.store(true, Ordering::Release);
    let cfg_corrupt = GeoDataConfig {
        geosite_url: "https://example.com/v2/geosite.dat".to_owned(),
        ..cfg_days.clone()
    };
    let tx4 = batch_tx.clone();
    assert!(manager.apply_config(&rt_handle, proxy_rx.clone(), cfg_corrupt.clone(), false, move |names, _| {
        let _ = tx4.send(names);
    }));
    rt_handle.block_on(async {
        tokio::time::sleep(Duration::from_millis(120)).await;
    });
    assert_eq!(fs::read(&geosite_path).unwrap(), before_corrupt);
    assert!(batch_rx.try_recv().is_err());

    // 退出标记生效后 apply_config 直接拒绝启动新任务。
    let cfg_exit = GeoDataConfig {
        geoip_url: "https://example.com/v3/geoip.dat".to_owned(),
        ..cfg_corrupt
    };
    let called = Arc::new(AtomicUsize::new(0));
    let called_bg = Arc::clone(&called);
    let notify = Arc::new(Notify::new());
    let notify_bg = Arc::clone(&notify);
    assert!(!manager.apply_config(&rt_handle, proxy_rx, cfg_exit, true, move |_, _| {
        called_bg.fetch_add(1, Ordering::SeqCst);
        notify_bg.notify_waiters();
    }));
    assert_eq!(called.load(Ordering::SeqCst), 0);

    manager.stop_tasks();
    let _ = fs::remove_dir_all(&dir);
}
