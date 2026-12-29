use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use super::config::{ProbeConfig, parse_skip_rule};
use super::detector::ProbeTarget;
use crate::routing::geodata::GeoDataStore;
use crate::routing::matcher::{
    CompiledExpr, EvalContext, MatchInput, collect_expr_refs, compile_expr_opt,
    eval_expr_outcome_with_options,
};

/// 跳过探测规则匹配器（直接编译并复用路由引擎规则条件表达式）。
#[derive(Clone, Default)]
pub struct SkipMatcher {
    rules: Vec<CompiledExpr>,
}

impl fmt::Debug for SkipMatcher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SkipMatcher")
            .field("rule_count", &self.rules.len())
            .finish()
    }
}

impl SkipMatcher {
    /// 根据规则条目列表构建无外部地理数据库的跳过匹配器；无效条目静默忽略。
    pub fn from_entries(entries: &[String]) -> Self {
        let parsed = parse_skip_entries(entries);
        Self::compile_parsed(&parsed, None)
    }

    /// 使用既有地理数据库存储编译跳过规则条目（按需加载 `GEOSITE`/`GEOIP`）。
    pub(crate) fn from_entries_with_geodata(
        entries: &[String],
        geodata: &mut GeoDataStore,
    ) -> Self {
        let parsed = parse_skip_entries(entries);
        let mut geosites = Vec::new();
        let mut geoips = Vec::new();
        collect_parsed_skip_refs(&parsed, &mut geosites, &mut geoips);
        if !geosites.is_empty() {
            geodata.ensure_geosites(&geosites);
        }
        if !geoips.is_empty() {
            geodata.ensure_geoips(&geoips);
        }
        Self::compile_parsed(&parsed, Some(geodata))
    }

    /// 基于已完成加载/重载的共享 `GeoDataStore` 只读编译跳过规则条目。
    pub(crate) fn compile_entries_with_geodata(
        entries: &[String],
        geodata: &GeoDataStore,
    ) -> Self {
        let parsed = parse_skip_entries(entries);
        Self::compile_parsed(&parsed, Some(geodata))
    }

    fn compile_parsed(
        parsed: &[crate::routing::parser::ParsedExpr],
        geodata: Option<&GeoDataStore>,
    ) -> Self {
        let empty_rulesets = HashMap::new();
        let rules = parsed
            .iter()
            .filter_map(|expr| compile_expr_opt(expr, geodata, &empty_rulesets))
            .collect();
        Self { rules }
    }

    /// 仅基于规范化目标判断（无进程信息时适用）。
    pub fn matches(&self, target: &ProbeTarget) -> bool {
        let input = match target {
            ProbeTarget::Domain(domain) => MatchInput {
                domain: Some(domain.as_str()),
                dst_ip: None,
                ip_family_hint: None,
                process_name: None,
                process_path: None,
            },
            ProbeTarget::Ip(ip) => MatchInput {
                domain: None,
                dst_ip: Some(ip.to_canonical()),
                ip_family_hint: None,
                process_name: None,
                process_path: None,
            },
        };
        self.matches_input(&input)
    }

    /// 基于完整路由匹配输入（域名、目标 IP 与进程元数据）判断是否命中人工跳过规则。
    pub fn matches_input(&self, input: &MatchInput<'_>) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let mut ctx = EvalContext::new(input, None);
        self.rules
            .iter()
            .any(|expr| eval_expr_sync(expr, &mut ctx))
    }
}

fn parse_skip_entries(entries: &[String]) -> Vec<crate::routing::parser::ParsedExpr> {
    entries
        .iter()
        .filter_map(|raw| parse_skip_rule(raw).ok())
        .collect()
}

fn collect_parsed_skip_refs(
    parsed: &[crate::routing::parser::ParsedExpr],
    geosites: &mut Vec<crate::routing::geodata::GeoSiteQuery>,
    geoips: &mut Vec<String>,
) {
    let mut rulesets = HashSet::new();
    for expr in parsed {
        collect_expr_refs(expr, geosites, geoips, &mut rulesets);
    }
}

/// 收集跳过规则列表中引用的全部 `GEOSITE` 与 `GEOIP` 键。
pub(crate) fn collect_skip_geodata_refs(
    entries: &[String],
    geosites: &mut Vec<crate::routing::geodata::GeoSiteQuery>,
    geoips: &mut Vec<String>,
) {
    let parsed = parse_skip_entries(entries);
    collect_parsed_skip_refs(&parsed, geosites, geoips);
}

fn eval_expr_sync(expr: &CompiledExpr, ctx: &mut EvalContext<'_>) -> bool {
    let mut fut = pin!(eval_expr_outcome_with_options(expr, ctx, true));
    let mut task_ctx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut task_ctx) {
        Poll::Ready(outcome) => outcome.is_matched(),
        Poll::Pending => false,
    }
}

const SECS_PER_DAY: u64 = 86_400;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AutoSkipEntry {
    target: String,
    skipped_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct SkipProbeAutoFile {
    targets: Vec<AutoSkipEntry>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_expired(skipped_at: u64, now: u64, ttl_days: u32) -> bool {
    let ttl_secs = u64::from(ttl_days).saturating_mul(SECS_PER_DAY);
    now.saturating_sub(skipped_at) >= ttl_secs
}

/// 自动跳过探测目标持久化存储（对应 `data/skip-probe-auto.yaml`）。
pub struct AutoSkipStore {
    path: Option<PathBuf>,
    targets: ArcSwap<HashMap<ProbeTarget, u64>>,
    ttl_days: AtomicU32,
    update_lock: Mutex<()>,
    write_lock: Mutex<()>,
}

impl AutoSkipStore {
    /// 创建纯内存自动跳过存储（供未传入持久化路径的测试或默认构造使用）。
    pub fn in_memory() -> Self {
        Self {
            path: None,
            targets: ArcSwap::from_pointee(HashMap::new()),
            ttl_days: AtomicU32::new(ProbeConfig::default().auto_skip_ttl_days),
            update_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
        }
    }

    /// 从磁盘加载自动跳过目标；文件缺失或解析失败时记录警告并回退为空集合。
    pub fn load(path: PathBuf, ttl_days: u32) -> Self {
        let now = now_unix_secs();
        let targets = load_auto_skip_targets(&path, now, ttl_days);
        Self {
            path: Some(path),
            targets: ArcSwap::from_pointee(targets),
            ttl_days: AtomicU32::new(ttl_days),
            update_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
        }
    }

    /// 更新过期天数并立即清理内存中的过期条目；若有清理则返回 `true`。
    pub fn set_ttl_days(&self, ttl_days: u32) -> bool {
        self.ttl_days.store(ttl_days, Ordering::Release);
        self.prune_expired_in_memory(now_unix_secs(), ttl_days)
    }

    /// 判断目标是否已进入自动跳过列表且未过期；命中过期项时短锁清理并返回 `false`。
    pub fn contains(&self, target: &ProbeTarget) -> bool {
        let current = self.targets.load();
        let Some(&skipped_at) = current.get(target) else {
            return false;
        };
        let now = now_unix_secs();
        let ttl_days = self.ttl_days.load(Ordering::Acquire);
        if is_expired(skipped_at, now, ttl_days) {
            self.prune_expired_in_memory(now, ttl_days);
            return false;
        }
        true
    }

    /// 线程安全插入自动跳过目标；若目标已存在且未过期则返回 `false`。
    pub fn insert(&self, target: ProbeTarget) -> bool {
        let Some(target) = target.normalize() else {
            return false;
        };
        let now = now_unix_secs();
        let ttl_days = self.ttl_days.load(Ordering::Acquire);
        let _guard = self
            .update_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.targets.load();
        if let Some(&existing_at) = current.get(&target)
            && !is_expired(existing_at, now, ttl_days)
        {
            return false;
        }
        let mut next = (**current).clone();
        next.retain(|_, &mut ts| !is_expired(ts, now, ttl_days));
        next.insert(target, now);
        self.targets.store(Arc::new(next));
        true
    }

    fn prune_expired_in_memory(&self, now: u64, ttl_days: u32) -> bool {
        let _guard = self
            .update_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.targets.load();
        if !current.values().any(|&ts| is_expired(ts, now, ttl_days)) {
            return false;
        }
        let mut next = (**current).clone();
        next.retain(|_, &mut ts| !is_expired(ts, now, ttl_days));
        self.targets.store(Arc::new(next));
        true
    }

    /// 将当前最新快照原子写入磁盘（锁序固定为 `update_lock` -> `write_lock`）。
    pub fn persist_current(&self) -> io::Result<()> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let now = now_unix_secs();
        let ttl_days = self.ttl_days.load(Ordering::Acquire);
        self.prune_expired_in_memory(now, ttl_days);
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh_now = now_unix_secs();
        let fresh_ttl = self.ttl_days.load(Ordering::Acquire);
        let mut list: Vec<(String, u64)> = self
            .targets
            .load()
            .iter()
            .filter(|(_, ts)| !is_expired(**ts, fresh_now, fresh_ttl))
            .map(|(target, ts)| (target.to_string(), *ts))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        let targets = list
            .into_iter()
            .map(|(target, skipped_at)| AutoSkipEntry { target, skipped_at })
            .collect();
        let yaml = serde_saphyr::to_string(&SkipProbeAutoFile { targets })
            .map_err(|error| io::Error::other(format!("序列化自动跳过探测文件失败：{error}")))?;
        vague_common::fs::atomic_write_file(path, yaml.as_bytes(), None)
    }

    /// 在运行时内异步落盘，无异步运行时时回退同步落盘；写盘失败仅记日志不 panic。
    pub fn persist_async(self: &Arc<Self>) {
        if self.path.is_none() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let store = Arc::clone(self);
                handle.spawn_blocking(move || store.persist_and_log());
            }
            Err(_) => self.persist_and_log(),
        }
    }

    fn persist_and_log(&self) {
        if let Err(error) = self.persist_current() {
            let path_desc = self
                .path
                .as_ref()
                .map_or_else(|| "<memory>".to_owned(), |p| p.display().to_string());
            crate::log::error(format_args!(
                "写入自动跳过探测文件失败（{path_desc}）：{error}"
            ));
        }
    }
}

fn load_auto_skip_targets(
    path: &PathBuf,
    now: u64,
    ttl_days: u32,
) -> HashMap<ProbeTarget, u64> {
    let text = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return HashMap::new(),
        Err(error) => {
            crate::log::warning(format_args!(
                "读取自动跳过探测文件失败（{}），已回退空列表：{error}",
                path.display()
            ));
            return HashMap::new();
        }
    };
    let parsed: SkipProbeAutoFile = match serde_saphyr::from_str(&text) {
        Ok(file) => file,
        Err(error) => {
            crate::log::warning(format_args!(
                "解析自动跳过探测文件失败（{}），已回退空列表：{error}",
                path.display()
            ));
            return HashMap::new();
        }
    };
    let mut out = HashMap::new();
    for entry in parsed.targets {
        let AutoSkipEntry { target: raw, skipped_at } = entry;
        if is_expired(skipped_at, now, ttl_days) {
            continue;
        }
        let Some(target) = parse_auto_skip_entry(&raw) else {
            continue;
        };
        out.entry(target)
            .and_modify(|existing| {
                if skipped_at > *existing {
                    *existing = skipped_at;
                }
            })
            .or_insert(skipped_at);
    }
    out
}

fn parse_auto_skip_entry(raw: &str) -> Option<ProbeTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    ProbeTarget::parse_str(trimmed)
}

#[cfg(test)]
#[path = "skip_test.rs"]
mod tests;
