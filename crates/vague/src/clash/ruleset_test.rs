use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::anyhow;
use tokio::sync::{Notify, mpsc, watch};
use vague_core::routing::{
    parser::{RuleSetBehavior, RuleSetFormat},
    ruleset::load_local_ruleset,
};

use super::*;

fn fast_policy(coalesce_window: Duration) -> RefreshPolicy {
    RefreshPolicy {
        immediate_backoffs: [
            Duration::ZERO,
            Duration::from_millis(30),
            Duration::from_millis(60),
        ],
        active_backoffs: [
            Duration::from_millis(30),
            Duration::from_millis(60),
            Duration::from_millis(90),
        ],
        coalesce_window,
    }
}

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

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_ruleset_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockFetcher {
    calls: Arc<AtomicUsize>,
    payload: Arc<Mutex<Result<Vec<u8>, String>>>,
    notify: Arc<Notify>,
}

impl RuleSetFetcher for MockFetcher {
    fn fetch(&self, _url: &str) -> FetchFuture {
        let calls = Arc::clone(&self.calls);
        let payload = Arc::clone(&self.payload);
        let notify = Arc::clone(&self.notify);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let res = payload.lock().unwrap().clone();
            notify.notify_waiters();
            res.map_err(|msg| anyhow!("{msg}"))
        })
    }
}

#[test]
fn atomic_write_file_replaces_existing_file_without_leaving_temp_files() {
    let dir = temp_dir("atomic_write");
    let target = dir.join("nested/rule.yaml");

    vague_common::fs::atomic_write_file(&target, b"rules:\n  - DOMAIN,a.com,DIRECT\n").unwrap();
    vague_common::fs::atomic_write_file(&target, b"rules:\n  - DOMAIN,b.com,REJECT\n").unwrap();

    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "rules:\n  - DOMAIN,b.com,REJECT\n"
    );
    let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["rule.yaml".to_owned()]);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn interval_zero_fetches_only_when_missing_and_preserves_old_file_on_bad_response() {
    let dir = temp_dir("interval_zero");
    let existing_provider = ParsedRuleProvider {
        name: "Existing".to_owned(),
        provider_type: RuleProviderType::Http,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Text,
        path: Some("existing.txt".to_owned()),
        url: Some("https://example.com/existing.txt".to_owned()),
        interval: 0,
    };
    let missing_provider = ParsedRuleProvider {
        name: "Missing".to_owned(),
        provider_type: RuleProviderType::Http,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Yaml,
        path: Some("nested/missing.yaml".to_owned()),
        url: Some("https://example.com/missing.yaml".to_owned()),
        interval: 0,
    };

    fs::write(dir.join("existing.txt"), b"local.example\n").unwrap();
    let local = load_local_ruleset(&dir, &existing_provider).unwrap();
    assert_eq!(local.len(), 1);

    let calls = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::clone(&calls),
        payload: Arc::new(Mutex::new(Ok(
            b"payload:\n  - '+.fetched.example'\n".to_vec()
        ))),
        notify: Arc::clone(&notify),
    });

    let mut providers = HashMap::new();
    providers.insert("Existing".to_owned(), existing_provider);
    providers.insert("Missing".to_owned(), missing_provider);

    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let current_gen = Arc::new(AtomicU64::new(1));
    let (_proxy_tx, proxy_rx) = watch::channel(false);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel::<(Vec<String>, u64)>();
    let mut tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &current_gen,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &providers,
        move |names, generation| {
            let _ = batch_tx.send((names, generation));
        },
    );

    let (names, updated_gen) = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    // 只有缺失的 Missing 被拉取一次，已存在的 Existing 未被拉取。
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(names, vec!["Missing".to_owned()]);
    assert_eq!(updated_gen, 1);
    assert!(dir.join("nested/missing.yaml").exists());
    tasks.shutdown();

    // 验证异常响应（YAML 语法损坏）不会污染已有本地文件，且过期 generation 回调被丢弃。
    let guarded_provider = ParsedRuleProvider {
        name: "Guarded".to_owned(),
        provider_type: RuleProviderType::Http,
        behavior: RuleSetBehavior::Domain,
        format: RuleSetFormat::Yaml,
        path: Some("guarded.yaml".to_owned()),
        url: Some("https://example.com/guarded.yaml".to_owned()),
        interval: 1,
    };
    fs::write(dir.join("guarded.yaml"), b"payload:\n  - 'keep.local'\n").unwrap();

    let bad_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::new(AtomicUsize::new(0)),
        payload: Arc::new(Mutex::new(Ok(b"payload: not-a-list\n".to_vec()))),
        notify: Arc::new(Notify::new()),
    });
    let mut bad_providers = HashMap::new();
    bad_providers.insert("Guarded".to_owned(), guarded_provider.clone());
    let mut bad_tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &bad_fetcher,
            generation: 1,
            current_generation: &current_gen,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &bad_providers,
        |_, _| {},
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    bad_tasks.shutdown();
    assert_eq!(
        fs::read_to_string(dir.join("guarded.yaml")).unwrap(),
        "payload:\n  - 'keep.local'\n"
    );

    // 验证 generation 变化后任务自动忽略过期拉取结果。
    let slow_started = Arc::new(Notify::new());
    let slow_finish = Arc::new(Notify::new());
    struct SlowFetcher {
        started: Arc<Notify>,
        finish: Arc<Notify>,
    }
    impl RuleSetFetcher for SlowFetcher {
        fn fetch(&self, _url: &str) -> FetchFuture {
            let started = Arc::clone(&self.started);
            let finish = Arc::clone(&self.finish);
            Box::pin(async move {
                started.notify_waiters();
                finish.notified().await;
                Ok(b"payload:\n  - 'stale.example'\n".to_vec())
            })
        }
    }
    let slow_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(SlowFetcher {
        started: Arc::clone(&slow_started),
        finish: Arc::clone(&slow_finish),
    });
    let stale_hits = Arc::new(AtomicUsize::new(0));
    let stale_hits_clone = Arc::clone(&stale_hits);
    let mut stale_providers = HashMap::new();
    stale_providers.insert(
        "Stale".to_owned(),
        ParsedRuleProvider {
            name: "Stale".to_owned(),
            path: Some("stale.yaml".to_owned()),
            interval: 0,
            ..guarded_provider
        },
    );
    let generation = Arc::new(AtomicU64::new(1));
    let mut stale_tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &slow_fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &stale_providers,
        move |_, _| {
            stale_hits_clone.fetch_add(1, Ordering::SeqCst);
        },
    );
    tokio::time::timeout(Duration::from_secs(2), slow_started.notified())
        .await
        .unwrap();
    generation.store(2, Ordering::Release);
    slow_finish.notify_waiters();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(stale_hits.load(Ordering::SeqCst), 0);
    assert!(!dir.join("stale.yaml").exists());
    stale_tasks.shutdown();

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn interval_positive_schedules_refresh_by_mtime() {
    let dir = temp_dir("mtime");
    let path = dir.join("timed.txt");
    fs::write(&path, b"old.example\n").unwrap();

    // 刚写入的文件 mtime 为当前时间，设置较长 interval 时不会立即触发拉取。
    let calls = Arc::new(AtomicUsize::new(0));
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::clone(&calls),
        payload: Arc::new(Mutex::new(Ok(b"new.example\n".to_vec()))),
        notify: Arc::new(Notify::new()),
    });
    let mut providers = HashMap::new();
    providers.insert(
        "Timed".to_owned(),
        ParsedRuleProvider {
            name: "Timed".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("timed.txt".to_owned()),
            url: Some("https://example.com/timed.txt".to_owned()),
            interval: 3600,
        },
    );
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (_proxy_tx, proxy_rx) = watch::channel(false);
    let mut tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &providers,
        |_, _| {},
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    tasks.shutdown();

    // 将文件修改时间设为已过期（距今 2 小时前），应立即触发一次刷新并更新本地文件。
    let old_time = SystemTime::now() - Duration::from_secs(7200);
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(old_time).unwrap();
    drop(file);

    let notify = Arc::new(Notify::new());
    let fetcher2: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::clone(&calls),
        payload: Arc::new(Mutex::new(Ok(b"refreshed.example\n".to_vec()))),
        notify: Arc::clone(&notify),
    });
    let mut tasks2 = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher2,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &providers,
        |_, _| {},
    );
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), "refreshed.example\n");
    tasks2.shutdown();

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn commit_lock_blocks_stale_write_and_write_failure_skips_publish() {
    let dir = temp_dir("commit_guard");
    let handle = tokio::runtime::Handle::current();
    let (_proxy_tx, proxy_rx) = watch::channel(false);

    // 1. 持有 commit_lock 期间发生 generation 变更，旧任务恢复后既不写盘也不回调。
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let notify = Arc::new(Notify::new());
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::new(AtomicUsize::new(0)),
        payload: Arc::new(Mutex::new(Ok(b"stale.example\n".to_vec()))),
        notify: Arc::clone(&notify),
    });
    let mut providers = HashMap::new();
    providers.insert(
        "Guarded".to_owned(),
        ParsedRuleProvider {
            name: "Guarded".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("guarded.txt".to_owned()),
            url: Some("https://example.com/guarded.txt".to_owned()),
            interval: 0,
        },
    );

    let published = Arc::new(AtomicUsize::new(0));
    let published_clone = Arc::clone(&published);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let lock_holder = Arc::clone(&commit_lock);
    let holder_thread = std::thread::spawn(move || {
        let _guard = lock_holder.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    locked_rx.recv().unwrap();

    let mut tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &providers,
        move |_, _| {
            published_clone.fetch_add(1, Ordering::SeqCst);
        },
    );
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    generation.store(2, Ordering::Release);
    release_tx.send(()).unwrap();
    holder_thread.join().unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!dir.join("guarded.txt").exists());
    assert_eq!(published.load(Ordering::SeqCst), 0);
    tasks.shutdown();

    // 2. 目标路径已存在非空同名目录导致原子写入失败时，禁止触发更新回调。
    fs::create_dir_all(dir.join("blocked_dir/inner")).unwrap();
    let mut fail_providers = HashMap::new();
    fail_providers.insert(
        "WriteFail".to_owned(),
        ParsedRuleProvider {
            name: "WriteFail".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("blocked_dir".to_owned()),
            url: Some("https://example.com/blocked.txt".to_owned()),
            interval: 1,
        },
    );
    let fail_calls = Arc::new(AtomicUsize::new(0));
    let fail_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::clone(&fail_calls),
        payload: Arc::new(Mutex::new(Ok(b"should_not_publish.example\n".to_vec()))),
        notify: Arc::new(Notify::new()),
    });
    let published_fail = Arc::clone(&published);
    let mut fail_tasks = spawn_http_refreshes(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fail_fetcher,
            generation: 2,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &fail_providers,
        move |_, _| {
            published_fail.fetch_add(1, Ordering::SeqCst);
        },
    );
    for _ in 0..100 {
        if fail_calls.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(fail_calls.load(Ordering::SeqCst) >= 1);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(published.load(Ordering::SeqCst), 0);
    fail_tasks.shutdown();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn spawns_http_refreshes_from_non_tokio_thread_with_explicit_handle() {
    let dir = temp_dir("explicit_handle");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = rt.handle().clone();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (_proxy_tx, proxy_rx) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(MockFetcher {
        calls: Arc::clone(&calls),
        payload: Arc::new(Mutex::new(Ok(b"external.example\n".to_vec()))),
        notify: Arc::new(Notify::new()),
    });

    let mut providers = HashMap::new();
    providers.insert(
        "External".to_owned(),
        ParsedRuleProvider {
            name: "External".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("external.txt".to_owned()),
            url: Some("https://example.com/external.txt".to_owned()),
            interval: 0,
        },
    );

    let published = Arc::new(AtomicUsize::new(0));
    let published_clone = Arc::clone(&published);
    let dir_clone = dir.clone();
    let mut tasks = std::thread::spawn(move || {
        assert!(tokio::runtime::Handle::try_current().is_err());
        spawn_http_refreshes(
            RefreshContext {
                runtime: &handle,
                ruleset_dir: &dir_clone,
                fetcher: &fetcher,
                generation: 1,
                current_generation: &generation,
                commit_lock: &commit_lock,
                proxy_active: proxy_rx,
            },
            &providers,
            move |_, _| {
                published_clone.fetch_add(1, Ordering::SeqCst);
            },
        )
    })
    .join()
    .unwrap();

    rt.block_on(async {
        for _ in 0..80 {
            if published.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(published.load(Ordering::SeqCst), 1);
    assert!(dir.join("external.txt").exists());
    tasks.shutdown();
    drop(rt);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_ruleset_fetcher_downloads_raw_bytes_via_network_http() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 1024];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nexample.com",
            )
            .await
            .unwrap();
    });

    let fetcher = HttpRuleSetFetcher::new(Duration::from_secs(2));
    let bytes = fetcher
        .fetch(&format!("http://{addr}/rules.txt"))
        .await
        .unwrap();
    assert_eq!(bytes, b"example.com");
    srv.await.unwrap();
}

#[tokio::test]
async fn http_ruleset_fetcher_error_sanitizes_credentials_in_url() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let fetcher = HttpRuleSetFetcher::new(Duration::from_millis(200));
    let secret_url = format!("http://user:topsecret@{addr}/rules.yaml?token=query-secret#frag");
    let err = fetcher.fetch(&secret_url).await.unwrap_err().to_string();
    assert!(
        !err.contains("topsecret"),
        "错误消息不得包含 userinfo: {err}"
    );
    assert!(
        !err.contains("query-secret"),
        "错误消息不得包含 query 凭据: {err}"
    );
    assert!(
        err.contains("/rules.yaml"),
        "脱敏后应保留路径定位信息: {err}"
    );
}

fn mock_url(path: &str) -> String {
    format!("{}://127.0.0.1/{path}", "http")
}

#[tokio::test]
async fn case_a_waits_for_proxy_then_retries_up_to_three_times_and_does_not_refetch_after_success()
{
    let dir = temp_dir("case_a_retry");
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (proxy_tx, proxy_rx) = watch::channel(false);

    let calls = Arc::new(AtomicUsize::new(0));
    let first_failed = Arc::new(Notify::new());
    let calls_bg = Arc::clone(&calls);
    let failed_bg = Arc::clone(&first_failed);
    // 第 1 次无代理失败；开启代理后第 1、2 次失败，第 3 次（总第 4 次）成功。
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_url: &str| {
        let idx = calls_bg.fetch_add(1, Ordering::SeqCst) + 1;
        let failed = Arc::clone(&failed_bg);
        Box::pin(async move {
            if idx == 1 {
                failed.notify_waiters();
                Err(anyhow!("无代理直连失败"))
            } else if idx <= 3 {
                Err(anyhow!("代理临时失败 #{idx}"))
            } else {
                Ok(b"recovered.example\n".to_vec())
            }
        })
    }));

    let mut providers = HashMap::new();
    providers.insert(
        "RetrySet".to_owned(),
        ParsedRuleProvider {
            name: "RetrySet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("retry.txt".to_owned()),
            url: Some(mock_url("retry.txt")),
            interval: 0,
        },
    );

    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, updated_gen| {
            let _ = batch_tx.send((names, updated_gen));
        },
    );

    tokio::time::timeout(Duration::from_secs(2), first_failed.notified())
        .await
        .unwrap();
    // 未开启代理期间严禁自动重试。
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 开启代理后立即触发重试，在第 3 次代理尝试成功并立即可见（无需等 5s 窗口）。
    proxy_tx.send_replace(true);
    let (names, updated_gen) = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, vec!["RetrySet".to_owned()]);
    assert_eq!(updated_gen, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        fs::read_to_string(dir.join("retry.txt")).unwrap(),
        "recovered.example\n"
    );

    // 成功后再次开关代理不得重复拉取。
    proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    proxy_tx.send_replace(true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    tasks.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn case_a_proxy_activation_cancels_inflight_direct_and_keeps_inflight_guard_for_coalescing() {
    let dir = temp_dir("case_a_cancel_inflight");
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (proxy_tx, proxy_rx) = watch::channel(false);

    let slow_started = Arc::new(Notify::new());
    let slow_direct_cancelled = Arc::new(AtomicBool::new(false));
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let fast_gate = Arc::new(Notify::new());

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let ss = Arc::clone(&slow_started);
    let sc = Arc::clone(&slow_direct_cancelled);
    let s_calls = Arc::clone(&slow_calls);
    let fg = Arc::clone(&fast_gate);
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |url: &str| {
        if url.ends_with("/fast.txt") {
            let fg = Arc::clone(&fg);
            Box::pin(async move {
                fg.notified().await;
                Ok(b"fast.example\n".to_vec())
            }) as FetchFuture
        } else {
            let call = s_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let ss = Arc::clone(&ss);
            let sc = Arc::clone(&sc);
            Box::pin(async move {
                if call == 1 {
                    let _drop_flag = DropFlag(sc);
                    ss.notify_waiters();
                    std::future::pending::<Result<Vec<u8>>>().await
                } else {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(b"slow-via-proxy.example\n".to_vec())
                }
            }) as FetchFuture
        }
    }));

    let mut providers = HashMap::new();
    providers.insert(
        "FastSet".to_owned(),
        ParsedRuleProvider {
            name: "FastSet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("fast.txt".to_owned()),
            url: Some(mock_url("fast.txt")),
            interval: 0,
        },
    );
    providers.insert(
        "SlowSet".to_owned(),
        ParsedRuleProvider {
            name: "SlowSet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("slow.txt".to_owned()),
            url: Some(mock_url("slow.txt")),
            interval: 0,
        },
    );

    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    // 等待 SlowSet 进入在途直连拉取，然后放行 FastSet 落盘入队。
    tokio::time::timeout(Duration::from_secs(2), slow_started.notified())
        .await
        .unwrap();
    fast_gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        batch_rx.try_recv().is_err(),
        "SlowSet 仍在途，FastSet 不得提前单独 flush"
    );

    // 开启代理：立即打断 SlowSet 在途直连并延续持有 InFlightGuard 转代理重试，合并为单次批量回调。
    proxy_tx.send_replace(true);
    let mut batch = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    batch.sort();
    assert!(slow_direct_cancelled.load(Ordering::Acquire));
    assert_eq!(slow_calls.load(Ordering::SeqCst), 2);
    assert_eq!(batch, vec!["FastSet".to_owned(), "SlowSet".to_owned()]);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), batch_rx.recv())
            .await
            .unwrap()
            .is_none(),
        "全部 interval=0 任务完成后汇聚器应干净退出且不发出第二批回调"
    );

    tasks.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_exhaustion_pauses_mid_backoff_without_consuming_attempt_and_stops_after_three() {
    let dir = temp_dir("pause_and_exhaust");
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (proxy_tx, proxy_rx) = watch::channel(true);

    // 1. 退避中途关闭代理暂停，不消耗 attempt；重开后立即执行未消耗的 attempt 并成功。
    let pause_calls = Arc::new(AtomicUsize::new(0));
    let first_done = Arc::new(Notify::new());
    let pc = Arc::clone(&pause_calls);
    let fd = Arc::clone(&first_done);
    let pause_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_url: &str| {
        let idx = pc.fetch_add(1, Ordering::SeqCst) + 1;
        let fd = Arc::clone(&fd);
        Box::pin(async move {
            if idx == 1 {
                fd.notify_waiters();
                Err(anyhow!("首次失败"))
            } else if idx <= 3 {
                Err(anyhow!("重试失败 #{idx}"))
            } else {
                Ok(b"resumed.example\n".to_vec())
            }
        })
    }));

    let mut providers = HashMap::new();
    providers.insert(
        "PauseSet".to_owned(),
        ParsedRuleProvider {
            name: "PauseSet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("pause.txt".to_owned()),
            url: Some(mock_url("pause.txt")),
            interval: 0,
        },
    );

    let policy = RefreshPolicy {
        immediate_backoffs: [
            Duration::ZERO,
            Duration::from_millis(80),
            Duration::from_millis(80),
        ],
        active_backoffs: [
            Duration::from_millis(200),
            Duration::from_millis(20),
            Duration::from_millis(20),
        ],
        coalesce_window: Duration::from_secs(5),
    };
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut pause_tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &pause_fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &providers,
        policy,
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    tokio::time::timeout(Duration::from_secs(2), first_done.notified())
        .await
        .unwrap();
    // 进入 200ms 退避期间立即关闭代理，等待超过 200ms 仍保持 1 次调用（暂停不消耗 attempt）。
    tokio::time::sleep(Duration::from_millis(20)).await;
    proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(pause_calls.load(Ordering::SeqCst), 1);

    // 重新开启代理：立即执行剩余全部 3 次完整 attempt（第 2、3、4 次调用），第 4 次成功！
    proxy_tx.send_replace(true);
    let names = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, vec!["PauseSet".to_owned()]);
    assert_eq!(pause_calls.load(Ordering::SeqCst), 4);
    pause_tasks.shutdown();

    // 2. 启动即开代理连续失败：1 次首拉 + 3 次退避重试 = 共 4 次后耗尽放弃，后续反复开关代理不再触发。
    let exhaust_calls = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&exhaust_calls);
    let exhaust_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_url: &str| {
        ec.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Err(anyhow!("恒定失败")) })
    }));
    let mut exhaust_providers = HashMap::new();
    exhaust_providers.insert(
        "ExhaustSet".to_owned(),
        ParsedRuleProvider {
            name: "ExhaustSet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("exhaust.txt".to_owned()),
            url: Some(mock_url("exhaust.txt")),
            interval: 0,
        },
    );
    let mut exhaust_tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &exhaust_fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &exhaust_providers,
        fast_policy(Duration::from_secs(5)),
        |_, _| panic!("恒定失败不得触发更新回调"),
    );

    for _ in 0..80 {
        if exhaust_calls.load(Ordering::SeqCst) == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(exhaust_calls.load(Ordering::SeqCst), 4);
    proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    proxy_tx.send_replace(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exhaust_calls.load(Ordering::SeqCst), 4);

    exhaust_tasks.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn interval_positive_shared_round_deadline_advances_to_next_round_without_double_sleep() {
    let dir = temp_dir("shared_round_deadline");
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (_proxy_tx, proxy_rx) = watch::channel(false);

    let calls = Arc::new(AtomicUsize::new(0));
    let second_called = Arc::new(Notify::new());
    let c_bg = Arc::clone(&calls);
    let s_bg = Arc::clone(&second_called);
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_url: &str| {
        let idx = c_bg.fetch_add(1, Ordering::SeqCst) + 1;
        let s_bg = Arc::clone(&s_bg);
        Box::pin(async move {
            if idx == 1 {
                Err(anyhow!("第 1 轮无代理失败"))
            } else {
                s_bg.notify_waiters();
                Ok(b"next-round.example\n".to_vec())
            }
        })
    }));

    let mut providers = HashMap::new();
    providers.insert(
        "PeriodicSet".to_owned(),
        ParsedRuleProvider {
            name: "PeriodicSet".to_owned(),
            provider_type: RuleProviderType::Http,
            behavior: RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            path: Some("periodic.txt".to_owned()),
            url: Some(mock_url("periodic.txt")),
            interval: 1,
        },
    );

    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let started = tokio::time::Instant::now();
    let mut tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    // 1 秒 round_deadline 到期后应直接进入第 2 轮（约 1s，而非 2s 二次休眠）。
    let names = tokio::time::timeout(Duration::from_millis(1600), batch_rx.recv())
        .await
        .expect("round_deadline 到期后必须直接进入下一常规周期")
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(names, vec!["PeriodicSet".to_owned()]);
    assert!(elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1600));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    tasks.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn coalescer_flushes_early_when_inflight_zero_and_splits_batches_on_window_timeout() {
    let dir = temp_dir("coalesce_window");
    let handle = tokio::runtime::Handle::current();
    let commit_lock = Arc::new(Mutex::new(()));
    let generation = Arc::new(AtomicU64::new(1));
    let (_proxy_tx, proxy_rx) = watch::channel(true);

    // 1. 两个同时完成的规则集在 5 秒窗口内汇聚为 1 次回调，且 in_flight 归零立即提前 flush。
    let fetcher_fast: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(|url: &str| {
        let delay = if url.ends_with("/a.txt") { 10 } else { 40 };
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok(b"batch.example\n".to_vec())
        })
    }));
    let mut fast_providers = HashMap::new();
    for (name, file) in [("SetA", "a.txt"), ("SetB", "b.txt")] {
        fast_providers.insert(
            name.to_owned(),
            ParsedRuleProvider {
                name: name.to_owned(),
                provider_type: RuleProviderType::Http,
                behavior: RuleSetBehavior::Domain,
                format: RuleSetFormat::Text,
                path: Some(file.to_owned()),
                url: Some(mock_url(file)),
                interval: 0,
            },
        );
    }

    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let started = tokio::time::Instant::now();
    let mut fast_tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher_fast,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx.clone(),
        },
        &fast_providers,
        fast_policy(Duration::from_secs(5)),
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    let mut first_batch = tokio::time::timeout(Duration::from_secs(1), batch_rx.recv())
        .await
        .expect("in_flight 归零时应立即提前 flush，不应等待 5 秒")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    first_batch.sort();
    assert_eq!(first_batch, vec!["SetA".to_owned(), "SetB".to_owned()]);
    fast_tasks.shutdown();

    // 2. 慢任务超过汇聚窗口（120ms）：快任务先于窗口到期 flush，慢任务完成后单独第二批 flush。
    let fetcher_split: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(|url: &str| {
        let delay = if url.ends_with("/quick.txt") { 10 } else { 260 };
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok(b"split.example\n".to_vec())
        })
    }));
    let mut split_providers = HashMap::new();
    for (name, file) in [("QuickSet", "quick.txt"), ("SlowSet", "slow.txt")] {
        split_providers.insert(
            name.to_owned(),
            ParsedRuleProvider {
                name: name.to_owned(),
                provider_type: RuleProviderType::Http,
                behavior: RuleSetBehavior::Domain,
                format: RuleSetFormat::Text,
                path: Some(file.to_owned()),
                url: Some(mock_url(file)),
                interval: 0,
            },
        );
    }

    let (split_tx, mut split_rx) = mpsc::unbounded_channel();
    let mut split_tasks = spawn_http_refreshes_with_policy(
        RefreshContext {
            runtime: &handle,
            ruleset_dir: &dir,
            fetcher: &fetcher_split,
            generation: 1,
            current_generation: &generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_rx,
        },
        &split_providers,
        fast_policy(Duration::from_millis(120)),
        move |names, _| {
            let _ = split_tx.send(names);
        },
    );

    let batch1 = tokio::time::timeout(Duration::from_secs(1), split_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let batch2 = tokio::time::timeout(Duration::from_secs(1), split_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(batch1, vec!["QuickSet".to_owned()]);
    assert_eq!(batch2, vec!["SlowSet".to_owned()]);

    split_tasks.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
