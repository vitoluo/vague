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
use vague_rule::{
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

fn mock_url(path: &str) -> String {
    format!("{}://127.0.0.1/{path}", "http")
}

fn http_provider(name: &str, path: &str, interval: u64) -> ParsedRuleProvider {
    let format = if path.ends_with(".yaml") {
        RuleSetFormat::Yaml
    } else {
        RuleSetFormat::Text
    };
    ParsedRuleProvider {
        name: name.to_owned(),
        provider_type: RuleProviderType::Http,
        behavior: RuleSetBehavior::Domain,
        format,
        path: Some(path.to_owned()),
        url: Some(mock_url(path)),
        interval,
    }
}

fn providers_map(items: impl IntoIterator<Item = ParsedRuleProvider>) -> HashMap<String, ParsedRuleProvider> {
    items.into_iter().map(|p| (p.name.clone(), p)).collect()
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

struct MockFetcher {
    calls: Arc<AtomicUsize>,
    payload: Arc<Mutex<Result<Vec<u8>, String>>>,
    notify: Arc<Notify>,
}

impl MockFetcher {
    fn ok(bytes: &'static [u8]) -> (Arc<dyn RuleSetFetcher>, Arc<AtomicUsize>, Arc<Notify>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let fetcher = Arc::new(Self {
            calls: Arc::clone(&calls),
            payload: Arc::new(Mutex::new(Ok(bytes.to_vec()))),
            notify: Arc::clone(&notify),
        });
        (fetcher, calls, notify)
    }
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

struct RulesetTestEnv {
    dir: PathBuf,
    commit_lock: Arc<Mutex<()>>,
    generation: Arc<AtomicU64>,
    proxy_tx: watch::Sender<bool>,
    proxy_rx: watch::Receiver<bool>,
}

impl RulesetTestEnv {
    fn new(tag: &str, proxy_active: bool) -> Self {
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
        let (proxy_tx, proxy_rx) = watch::channel(proxy_active);
        Self {
            dir,
            commit_lock: Arc::new(Mutex::new(())),
            generation: Arc::new(AtomicU64::new(1)),
            proxy_tx,
            proxy_rx,
        }
    }

    fn spawn(
        &self,
        handle: &tokio::runtime::Handle,
        fetcher: &Arc<dyn RuleSetFetcher>,
        generation: u64,
        providers: &HashMap<String, ParsedRuleProvider>,
        on_update: impl Fn(Vec<String>, u64) + Send + Sync + 'static,
    ) -> RefreshTaskGroup {
        spawn_http_refreshes(
            RefreshContext {
                runtime: handle,
                ruleset_dir: &self.dir,
                fetcher,
                generation,
                current_generation: &self.generation,
                commit_lock: &self.commit_lock,
                proxy_active: self.proxy_rx.clone(),
            },
            providers,
            on_update,
        )
    }

    fn spawn_with_policy(
        &self,
        handle: &tokio::runtime::Handle,
        fetcher: &Arc<dyn RuleSetFetcher>,
        providers: &HashMap<String, ParsedRuleProvider>,
        policy: RefreshPolicy,
        on_update: impl Fn(Vec<String>, u64) + Send + Sync + 'static,
    ) -> RefreshTaskGroup {
        spawn_http_refreshes_with_policy(
            RefreshContext {
                runtime: handle,
                ruleset_dir: &self.dir,
                fetcher,
                generation: 1,
                current_generation: &self.generation,
                commit_lock: &self.commit_lock,
                proxy_active: self.proxy_rx.clone(),
            },
            providers,
            policy,
            on_update,
        )
    }
}

impl Drop for RulesetTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn atomic_write_file_replaces_existing_file_without_leaving_temp_files() {
    let env = RulesetTestEnv::new("atomic_write", false);
    let target = env.dir.join("nested/rule.yaml");

    vague_common::fs::atomic_write_file(&target, b"rules:\n  - DOMAIN,a.com,DIRECT\n", None).unwrap();
    vague_common::fs::atomic_write_file(&target, b"rules:\n  - DOMAIN,b.com,REJECT\n", None).unwrap();

    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "rules:\n  - DOMAIN,b.com,REJECT\n"
    );
    let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["rule.yaml".to_owned()]);
}

#[tokio::test]
async fn interval_zero_fetches_only_when_missing_and_preserves_old_file_on_bad_response() {
    let env = RulesetTestEnv::new("interval_zero", false);
    let handle = tokio::runtime::Handle::current();
    let existing = http_provider("Existing", "existing.txt", 0);
    let missing = http_provider("Missing", "nested/missing.yaml", 0);

    fs::write(env.dir.join("existing.txt"), b"local.example\n").unwrap();
    assert_eq!(load_local_ruleset(&env.dir, &existing).unwrap().len(), 1);

    let (fetcher, calls, _) = MockFetcher::ok(b"payload:\n  - '+.fetched.example'\n");
    let providers = providers_map([existing, missing]);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel::<(Vec<String>, u64)>();
    let mut tasks = env.spawn(&handle, &fetcher, 1, &providers, move |names, updated_gen| {
        let _ = batch_tx.send((names, updated_gen));
    });

    let (names, updated_gen) = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(names, vec!["Missing".to_owned()]);
    assert_eq!(updated_gen, 1);
    assert!(env.dir.join("nested/missing.yaml").exists());
    tasks.shutdown();

    // 表驱动验证：损坏 YAML 不覆盖本地文件，且 generation 变更后丢弃过期结果。
    fs::write(env.dir.join("guarded.yaml"), b"payload:\n  - 'keep.local'\n").unwrap();
    let (bad_fetcher, _, _) = MockFetcher::ok(b"payload: not-a-list\n");
    let bad_providers = providers_map([http_provider("Guarded", "guarded.yaml", 1)]);
    let mut bad_tasks = env.spawn(&handle, &bad_fetcher, 1, &bad_providers, |_, _| {});
    tokio::time::sleep(Duration::from_millis(50)).await;
    bad_tasks.shutdown();
    assert_eq!(
        fs::read_to_string(env.dir.join("guarded.yaml")).unwrap(),
        "payload:\n  - 'keep.local'\n"
    );

    let slow_started = Arc::new(Notify::new());
    let slow_finish = Arc::new(Notify::new());
    let (ss, sf) = (Arc::clone(&slow_started), Arc::clone(&slow_finish));
    let slow_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_: &str| {
        let (started, finish) = (Arc::clone(&ss), Arc::clone(&sf));
        Box::pin(async move {
            started.notify_waiters();
            finish.notified().await;
            Ok(b"payload:\n  - 'stale.example'\n".to_vec())
        })
    }));
    let stale_hits = Arc::new(AtomicUsize::new(0));
    let stale_hits_bg = Arc::clone(&stale_hits);
    let stale_providers = providers_map([http_provider("Stale", "stale.yaml", 0)]);
    let mut stale_tasks = env.spawn(&handle, &slow_fetcher, 1, &stale_providers, move |_, _| {
        stale_hits_bg.fetch_add(1, Ordering::SeqCst);
    });
    tokio::time::timeout(Duration::from_secs(2), slow_started.notified())
        .await
        .unwrap();
    env.generation.store(2, Ordering::Release);
    slow_finish.notify_waiters();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(stale_hits.load(Ordering::SeqCst), 0);
    assert!(!env.dir.join("stale.yaml").exists());
    stale_tasks.shutdown();
}

#[tokio::test]
async fn interval_positive_schedules_refresh_by_mtime() {
    let env = RulesetTestEnv::new("mtime", false);
    let handle = tokio::runtime::Handle::current();
    let path = env.dir.join("timed.txt");
    fs::write(&path, b"old.example\n").unwrap();

    let providers = providers_map([http_provider("Timed", "timed.txt", 3600)]);
    let (fetcher, calls, _) = MockFetcher::ok(b"new.example\n");
    let mut tasks = env.spawn(&handle, &fetcher, 1, &providers, |_, _| {});
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    tasks.shutdown();

    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    drop(file);

    let (fetcher2, calls2, notify2) = MockFetcher::ok(b"refreshed.example\n");
    let mut tasks2 = env.spawn(&handle, &fetcher2, 1, &providers, |_, _| {});
    tokio::time::timeout(Duration::from_secs(2), notify2.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), "refreshed.example\n");
    tasks2.shutdown();
}

#[tokio::test]
async fn commit_lock_blocks_stale_write_and_write_failure_skips_publish() {
    let env = RulesetTestEnv::new("commit_guard", false);
    let handle = tokio::runtime::Handle::current();
    let published = Arc::new(AtomicUsize::new(0));

    let (fetcher, _, notify) = MockFetcher::ok(b"stale.example\n");
    let providers = providers_map([http_provider("Guarded", "guarded.txt", 0)]);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let lock_holder = Arc::clone(&env.commit_lock);
    let holder_thread = std::thread::spawn(move || {
        let _guard = lock_holder.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    locked_rx.recv().unwrap();

    let pub_bg = Arc::clone(&published);
    let mut tasks = env.spawn(&handle, &fetcher, 1, &providers, move |_, _| {
        pub_bg.fetch_add(1, Ordering::SeqCst);
    });
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    env.generation.store(2, Ordering::Release);
    release_tx.send(()).unwrap();
    holder_thread.join().unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!env.dir.join("guarded.txt").exists());
    assert_eq!(published.load(Ordering::SeqCst), 0);
    tasks.shutdown();

    fs::create_dir_all(env.dir.join("blocked_dir/inner")).unwrap();
    let fail_providers = providers_map([http_provider("WriteFail", "blocked_dir", 1)]);
    let (fail_fetcher, fail_calls, _) = MockFetcher::ok(b"should_not_publish.example\n");
    let pub_fail = Arc::clone(&published);
    let mut fail_tasks = env.spawn(&handle, &fail_fetcher, 2, &fail_providers, move |_, _| {
        pub_fail.fetch_add(1, Ordering::SeqCst);
    });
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
}

#[test]
fn spawns_http_refreshes_from_non_tokio_thread_with_explicit_handle() {
    let env = RulesetTestEnv::new("explicit_handle", false);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = rt.handle().clone();
    let (fetcher, calls, _) = MockFetcher::ok(b"external.example\n");
    let providers = providers_map([http_provider("External", "external.txt", 0)]);
    let published = Arc::new(AtomicUsize::new(0));
    let published_clone = Arc::clone(&published);
    let dir_clone = env.dir.clone();
    let commit_lock = Arc::clone(&env.commit_lock);
    let generation = Arc::clone(&env.generation);
    let proxy_rx = env.proxy_rx.clone();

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
    assert!(env.dir.join("external.txt").exists());
    tasks.shutdown();
    drop(rt);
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
    assert!(!err.contains("topsecret"), "错误消息不得包含 userinfo: {err}");
    assert!(!err.contains("query-secret"), "错误消息不得包含 query 凭据: {err}");
    assert!(err.contains("/rules.yaml"), "脱敏后应保留路径定位信息: {err}");
}

#[tokio::test]
async fn case_a_waits_for_proxy_then_retries_up_to_three_times_and_does_not_refetch_after_success()
{
    let env = RulesetTestEnv::new("case_a_retry", false);
    let handle = tokio::runtime::Handle::current();
    let calls = Arc::new(AtomicUsize::new(0));
    let first_failed = Arc::new(Notify::new());
    let (calls_bg, failed_bg) = (Arc::clone(&calls), Arc::clone(&first_failed));
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_: &str| {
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

    let providers = providers_map([http_provider("RetrySet", "retry.txt", 0)]);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut tasks = env.spawn_with_policy(
        &handle,
        &fetcher,
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, updated_gen| {
            let _ = batch_tx.send((names, updated_gen));
        },
    );

    tokio::time::timeout(Duration::from_secs(2), first_failed.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    env.proxy_tx.send_replace(true);
    let (names, updated_gen) = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, vec!["RetrySet".to_owned()]);
    assert_eq!(updated_gen, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        fs::read_to_string(env.dir.join("retry.txt")).unwrap(),
        "recovered.example\n"
    );

    env.proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    env.proxy_tx.send_replace(true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    tasks.shutdown();
}

#[tokio::test]
async fn case_a_proxy_activation_cancels_inflight_direct_and_keeps_inflight_guard_for_coalescing() {
    let env = RulesetTestEnv::new("case_a_cancel_inflight", false);
    let handle = tokio::runtime::Handle::current();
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

    let (ss, sc, s_calls, fg) = (
        Arc::clone(&slow_started),
        Arc::clone(&slow_direct_cancelled),
        Arc::clone(&slow_calls),
        Arc::clone(&fast_gate),
    );
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |url: &str| {
        if url.ends_with("/fast.txt") {
            let fg = Arc::clone(&fg);
            Box::pin(async move {
                fg.notified().await;
                Ok(b"fast.example\n".to_vec())
            }) as FetchFuture
        } else {
            let call = s_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let (ss, sc) = (Arc::clone(&ss), Arc::clone(&sc));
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

    let providers = providers_map([
        http_provider("FastSet", "fast.txt", 0),
        http_provider("SlowSet", "slow.txt", 0),
    ]);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut tasks = env.spawn_with_policy(
        &handle,
        &fetcher,
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    tokio::time::timeout(Duration::from_secs(2), slow_started.notified())
        .await
        .unwrap();
    fast_gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        batch_rx.try_recv().is_err(),
        "SlowSet 仍在途，FastSet 不得提前单独 flush"
    );

    env.proxy_tx.send_replace(true);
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
}

#[tokio::test]
async fn proxy_exhaustion_pauses_mid_backoff_without_consuming_attempt_and_stops_after_three() {
    let env = RulesetTestEnv::new("pause_and_exhaust", true);
    let handle = tokio::runtime::Handle::current();

    let pause_calls = Arc::new(AtomicUsize::new(0));
    let first_done = Arc::new(Notify::new());
    let (pc, fd) = (Arc::clone(&pause_calls), Arc::clone(&first_done));
    let pause_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_: &str| {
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
    let providers = providers_map([http_provider("PauseSet", "pause.txt", 0)]);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let mut pause_tasks =
        env.spawn_with_policy(&handle, &pause_fetcher, &providers, policy, move |names, _| {
            let _ = batch_tx.send(names);
        });

    tokio::time::timeout(Duration::from_secs(2), first_done.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    env.proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(pause_calls.load(Ordering::SeqCst), 1);

    env.proxy_tx.send_replace(true);
    let names = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, vec!["PauseSet".to_owned()]);
    assert_eq!(pause_calls.load(Ordering::SeqCst), 4);
    pause_tasks.shutdown();

    let exhaust_calls = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&exhaust_calls);
    let exhaust_fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_: &str| {
        ec.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Err(anyhow!("恒定失败")) })
    }));
    let exhaust_providers = providers_map([http_provider("ExhaustSet", "exhaust.txt", 0)]);
    let mut exhaust_tasks = env.spawn_with_policy(
        &handle,
        &exhaust_fetcher,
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
    env.proxy_tx.send_replace(false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    env.proxy_tx.send_replace(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exhaust_calls.load(Ordering::SeqCst), 4);
    exhaust_tasks.shutdown();
}

#[tokio::test]
async fn interval_positive_shared_round_deadline_advances_to_next_round_without_double_sleep() {
    let env = RulesetTestEnv::new("shared_round_deadline", false);
    let handle = tokio::runtime::Handle::current();
    let calls = Arc::new(AtomicUsize::new(0));
    let c_bg = Arc::clone(&calls);
    let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |_: &str| {
        let idx = c_bg.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            if idx == 1 {
                Err(anyhow!("第 1 轮无代理失败"))
            } else {
                Ok(b"next-round.example\n".to_vec())
            }
        })
    }));
    let providers = providers_map([http_provider("PeriodicSet", "periodic.txt", 1)]);
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel();
    let started = tokio::time::Instant::now();
    let mut tasks = env.spawn_with_policy(
        &handle,
        &fetcher,
        &providers,
        fast_policy(Duration::from_secs(5)),
        move |names, _| {
            let _ = batch_tx.send(names);
        },
    );

    let names = tokio::time::timeout(Duration::from_millis(1600), batch_rx.recv())
        .await
        .expect("round_deadline 到期后必须直接进入下一常规周期")
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(names, vec!["PeriodicSet".to_owned()]);
    assert!(elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1600));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    tasks.shutdown();
}

#[tokio::test]
async fn coalescer_flushes_early_when_inflight_zero_and_splits_batches_on_window_timeout() {
    let env = RulesetTestEnv::new("coalesce_window", true);
    let handle = tokio::runtime::Handle::current();
    struct CoalesceCase {
        tag: &'static str,
        first: (&'static str, &'static str, u64),
        second: (&'static str, &'static str, u64),
        window: Duration,
        expected_batches: Vec<Vec<&'static str>>,
    }
    let cases = [
        CoalesceCase {
            tag: "early_flush",
            first: ("SetA", "a.txt", 10),
            second: ("SetB", "b.txt", 40),
            window: Duration::from_secs(5),
            expected_batches: vec![vec!["SetA", "SetB"]],
        },
        CoalesceCase {
            tag: "split_window",
            first: ("QuickSet", "quick.txt", 10),
            second: ("SlowSet", "slow.txt", 260),
            window: Duration::from_millis(120),
            expected_batches: vec![vec!["QuickSet"], vec!["SlowSet"]],
        },
    ];

    for CoalesceCase {
        tag,
        first: (n1, f1, d1),
        second: (n2, f2, d2),
        window,
        expected_batches,
    } in cases
    {
        let f1_suffix = format!("/{f1}");
        let fetcher: Arc<dyn RuleSetFetcher> = Arc::new(FnFetcher(move |url: &str| {
            let delay = if url.ends_with(&f1_suffix) { d1 } else { d2 };
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                Ok(b"batch.example\n".to_vec())
            })
        }));
        let providers = providers_map([http_provider(n1, f1, 0), http_provider(n2, f2, 0)]);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let started = tokio::time::Instant::now();
        let mut tasks = env.spawn_with_policy(
            &handle,
            &fetcher,
            &providers,
            fast_policy(window),
            move |names, _| {
                let _ = tx.send(names);
            },
        );
        for expected in expected_batches {
            let mut batch = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{tag} 批次等待超时"))
                .unwrap();
            batch.sort();
            assert_eq!(batch, expected.into_iter().map(str::to_owned).collect::<Vec<_>>());
        }
        if tag == "early_flush" {
            assert!(started.elapsed() < Duration::from_secs(1));
        }
        tasks.shutdown();
    }
}
