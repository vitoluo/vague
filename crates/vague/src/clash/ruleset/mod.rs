// 远程托管资源（规则集与 GeoData 等）刷新对外契约与任务启动入口。

mod coalescer;
mod runner;

use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize},
    },
    time::Duration,
};

use anyhow::Result;
use tokio::{
    sync::{Notify, mpsc, watch},
    task::JoinHandle,
};
use vague_rule::{
    parser::{ParsedRuleProvider, RuleProviderType},
    ruleset::{parse_ruleset_bytes_with_warnings, resolve_provider_path},
};

use coalescer::{CoalescerTask, run_coalescer};
use runner::{ProviderTask, compute_initial_refresh_delay, run_provider_task};

/// 远程资源内容校验回调。
pub(crate) type ResourceValidator = Arc<dyn Fn(&[u8]) -> Result<()> + Send + Sync>;

/// 通用远程托管资源刷新描述（支持规则集与 GeoData 等）。
#[derive(Clone)]
pub(crate) struct ManagedResource {
    pub name: String,
    pub label: String,
    pub url: String,
    pub target_path: PathBuf,
    pub interval_secs: u64,
    pub force_now: bool,
    pub validator: ResourceValidator,
}

/// 通用远程托管资源后台刷新启动上下文。
pub(crate) struct ManagedRefreshContext<'a> {
    pub runtime: &'a tokio::runtime::Handle,
    pub fetcher: &'a Arc<dyn RuleSetFetcher>,
    pub generation: u64,
    pub current_generation: &'a Arc<AtomicU64>,
    pub commit_lock: &'a Arc<Mutex<()>>,
    pub proxy_active: watch::Receiver<bool>,
}

/// 远程规则集拉取返回 Future 类型。
pub(crate) type FetchFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'static>>;

/// 远程 RULE-SET 出站拉取抽象，由调用方注入以经内部路由出站请求。
pub(crate) trait RuleSetFetcher: Send + Sync {
    /// 拉取指定 URL 的原始规则集字节流。
    fn fetch(&self, url: &str) -> FetchFuture;
}

const DEFAULT_RULESET_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const PROXY_RETRY_MAX_ATTEMPTS: usize = 3;
const COALESCE_WINDOW: Duration = Duration::from_secs(5);

/// 规则集重试与批次汇聚策略参数。
#[derive(Clone, Copy, Debug)]
pub(crate) struct RefreshPolicy {
    pub immediate_backoffs: [Duration; PROXY_RETRY_MAX_ATTEMPTS],
    pub active_backoffs: [Duration; PROXY_RETRY_MAX_ATTEMPTS],
    pub coalesce_window: Duration,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            immediate_backoffs: [
                Duration::ZERO,
                Duration::from_secs(2),
                Duration::from_secs(4),
            ],
            active_backoffs: [
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
            ],
            coalesce_window: COALESCE_WINDOW,
        }
    }
}

/// 基于应用内部 HTTP 客户端的默认规则集拉取器（开启代理时经本地 HTTP 代理出站；代理与 TUN 全关闭时走宿主 OS 直连）。
#[derive(Clone, Debug)]
pub(crate) struct HttpRuleSetFetcher {
    timeout: Duration,
}

impl HttpRuleSetFetcher {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Default for HttpRuleSetFetcher {
    fn default() -> Self {
        Self::new(DEFAULT_RULESET_FETCH_TIMEOUT)
    }
}

impl RuleSetFetcher for HttpRuleSetFetcher {
    fn fetch(&self, url: &str) -> FetchFuture {
        let url = url.to_owned();
        let timeout = self.timeout;
        Box::pin(async move {
            crate::network::http::download_bytes(&url, timeout)
                .await
                .map_err(|error| {
                    let safe_url = crate::network::http::sanitize_url(&url);
                    anyhow::anyhow!("拉取远程资源 {safe_url} 失败：{error}")
                })
        })
    }
}

/// 规则集后台刷新任务组；释放或显式关闭时取消所有后台任务。
pub(crate) struct RefreshTaskGroup {
    stop_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl RefreshTaskGroup {
    /// 创建空任务组。
    pub fn empty() -> Self {
        let (stop_tx, _) = watch::channel(false);
        Self {
            stop_tx,
            handles: Vec::new(),
        }
    }

    /// 停止并中止所有后台刷新任务。
    pub fn shutdown(&mut self) {
        let _ = self.stop_tx.send(true);
        for handle in self.handles.drain(..) {
            handle.abort();
        }
    }
}

impl Drop for RefreshTaskGroup {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 远程规则集后台刷新启动上下文。
pub(crate) struct RefreshContext<'a> {
    pub runtime: &'a tokio::runtime::Handle,
    pub ruleset_dir: &'a Path,
    pub fetcher: &'a Arc<dyn RuleSetFetcher>,
    pub generation: u64,
    pub current_generation: &'a Arc<AtomicU64>,
    pub commit_lock: &'a Arc<Mutex<()>>,
    pub proxy_active: watch::Receiver<bool>,
}

/// 为全部远程 `http` 规则集启动后台刷新任务，校验并原子落盘后经 5 秒汇聚窗口批量通知核心增量重载。
pub(crate) fn spawn_http_refreshes<F>(
    ctx: RefreshContext<'_>,
    providers: &HashMap<String, ParsedRuleProvider>,
    on_updated: F,
) -> RefreshTaskGroup
where
    F: Fn(Vec<String>, u64) + Send + Sync + 'static,
{
    spawn_http_refreshes_with_policy(ctx, providers, RefreshPolicy::default(), on_updated)
}

pub(crate) fn spawn_managed_refreshes_with_policy<F>(
    ctx: ManagedRefreshContext<'_>,
    resources: Vec<ManagedResource>,
    policy: RefreshPolicy,
    on_updated: F,
) -> RefreshTaskGroup
where
    F: Fn(Vec<String>, u64) + Send + Sync + 'static,
{
    let ManagedRefreshContext {
        runtime,
        fetcher,
        generation,
        current_generation,
        commit_lock,
        proxy_active,
    } = ctx;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut handles = Vec::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_idle = Arc::new(Notify::new());
    let (updated_tx, updated_rx) = mpsc::unbounded_channel();

    for resource in resources {
        if !resource.force_now && resource.interval_secs == 0 && resource.target_path.exists() {
            continue;
        }
        let initial_delay = if resource.force_now || resource.interval_secs == 0 {
            Duration::ZERO
        } else {
            compute_initial_refresh_delay(
                &resource.target_path,
                Duration::from_secs(resource.interval_secs),
            )
        };
        let task = ProviderTask {
            name: resource.name,
            label: resource.label,
            url: resource.url,
            target_path: resource.target_path,
            validator: resource.validator,
            interval_secs: resource.interval_secs,
            initial_delay,
            blocking_runtime: runtime.clone(),
            fetcher: Arc::clone(fetcher),
            generation,
            current_generation: Arc::clone(current_generation),
            commit_lock: Arc::clone(commit_lock),
            stop_rx: stop_rx.clone(),
            proxy_active: proxy_active.clone(),
            in_flight: Arc::clone(&in_flight),
            in_flight_idle: Arc::clone(&in_flight_idle),
            updated_tx: updated_tx.clone(),
            policy,
        };
        handles.push(runtime.spawn(run_provider_task(task)));
    }

    drop(updated_tx);
    if !handles.is_empty() {
        let coalescer = CoalescerTask {
            updated_rx,
            in_flight,
            in_flight_idle,
            stop_rx,
            generation,
            current_generation: Arc::clone(current_generation),
            coalesce_window: policy.coalesce_window,
            on_updated: Arc::new(on_updated),
        };
        handles.push(runtime.spawn(run_coalescer(coalescer)));
    }

    RefreshTaskGroup { stop_tx, handles }
}

pub(crate) fn spawn_http_refreshes_with_policy<F>(
    ctx: RefreshContext<'_>,
    providers: &HashMap<String, ParsedRuleProvider>,
    policy: RefreshPolicy,
    on_updated: F,
) -> RefreshTaskGroup
where
    F: Fn(Vec<String>, u64) + Send + Sync + 'static,
{
    let RefreshContext {
        runtime,
        ruleset_dir,
        fetcher,
        generation,
        current_generation,
        commit_lock,
        proxy_active,
    } = ctx;
    let mut resources = Vec::new();
    for provider in providers.values() {
        if provider.provider_type != RuleProviderType::Http {
            continue;
        }
        let Some(url) = provider.url.clone() else {
            continue;
        };
        let target_path = match resolve_provider_path(ruleset_dir, provider) {
            Ok(path) => path,
            Err(error) => {
                crate::log::warning(format_args!(
                    "跳过远程规则集 {} 刷新：{error}",
                    provider.name
                ));
                continue;
            }
        };
        let behavior = provider.behavior;
        let format = provider.format;
        resources.push(ManagedResource {
            name: provider.name.clone(),
            label: "远程规则集".to_owned(),
            url,
            target_path,
            interval_secs: provider.interval,
            force_now: false,
            validator: Arc::new(move |bytes| {
                parse_ruleset_bytes_with_warnings(bytes, behavior, format, &mut crate::log::warning)
                    .map(|_| ())
            }),
        });
    }
    spawn_managed_refreshes_with_policy(
        ManagedRefreshContext {
            runtime,
            fetcher,
            generation,
            current_generation,
            commit_lock,
            proxy_active,
        },
        resources,
        policy,
        on_updated,
    )
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
