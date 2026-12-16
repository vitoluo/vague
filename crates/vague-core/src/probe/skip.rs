use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use super::config::parse_skip_rule;
use super::detector::ProbeTarget;
use crate::routing::geodata::GeoDataStore;
use crate::routing::matcher::{
    CompiledExpr, EvalContext, MatchInput, collect_expr_refs, compile_expr,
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
        let empty_geodata = GeoDataStore::new(PathBuf::new(), PathBuf::new());
        Self::compile_parsed(&parsed, &empty_geodata)
    }

    /// 使用既有地理数据库存储编译跳过规则条目（支持 `GEOSITE`/`GEOIP`）。
    pub(crate) fn from_entries_with_geodata(
        entries: &[String],
        geodata: &mut GeoDataStore,
    ) -> Self {
        let parsed = parse_skip_entries(entries);
        let mut geosites = Vec::new();
        let mut geoips = Vec::new();
        let mut rulesets = HashSet::new();
        for expr in &parsed {
            collect_expr_refs(expr, &mut geosites, &mut geoips, &mut rulesets);
        }
        if !geosites.is_empty() {
            geodata.ensure_geosites(&geosites);
        }
        if !geoips.is_empty() {
            geodata.ensure_geoips(&geoips);
        }
        Self::compile_parsed(&parsed, geodata)
    }

    fn compile_parsed(
        parsed: &[crate::routing::parser::ParsedExpr],
        geodata: &GeoDataStore,
    ) -> Self {
        let empty_rulesets = HashMap::new();
        let rules = parsed
            .iter()
            .filter_map(|expr| compile_expr(expr, geodata, &empty_rulesets))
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

fn eval_expr_sync(expr: &CompiledExpr, ctx: &mut EvalContext<'_>) -> bool {
    let mut fut = pin!(eval_expr_outcome_with_options(expr, ctx, true));
    let mut task_ctx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut task_ctx) {
        Poll::Ready(outcome) => outcome.is_matched(),
        Poll::Pending => false,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct SkipProbeAutoFile {
    targets: Vec<String>,
}

/// 自动跳过探测目标持久化存储（对应 `data/skip-probe-auto.yaml`）。
pub struct AutoSkipStore {
    path: Option<PathBuf>,
    targets: ArcSwap<HashSet<ProbeTarget>>,
    update_lock: Mutex<()>,
    write_lock: Mutex<()>,
}

impl AutoSkipStore {
    /// 创建纯内存自动跳过存储（供未传入持久化路径的测试或默认构造使用）。
    pub fn in_memory() -> Self {
        Self {
            path: None,
            targets: ArcSwap::from_pointee(HashSet::new()),
            update_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
        }
    }

    /// 从磁盘加载自动跳过目标；文件缺失或解析失败时记录警告并回退为空集合。
    pub fn load(path: PathBuf) -> Self {
        let targets = load_auto_skip_targets(&path);
        Self {
            path: Some(path),
            targets: ArcSwap::from_pointee(targets),
            update_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
        }
    }

    /// 无锁判断目标是否已进入自动跳过列表。
    pub fn contains(&self, target: &ProbeTarget) -> bool {
        self.targets.load().contains(target)
    }

    /// 线程安全插入自动跳过目标；若目标已存在则返回 `false`。
    pub fn insert(&self, target: ProbeTarget) -> bool {
        let Some(target) = normalize_probe_target(target) else {
            return false;
        };
        let _guard = self
            .update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.targets.load();
        if current.contains(&target) {
            return false;
        }
        let mut next = (**current).clone();
        next.insert(target);
        self.targets.store(Arc::new(next));
        true
    }

    /// 将当前最新快照原子写入磁盘（持写入锁防止并发旧快照覆盖新快照）。
    pub fn persist_current(&self) -> io::Result<()> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut list: Vec<String> = self
            .targets
            .load()
            .iter()
            .map(ToString::to_string)
            .collect();
        list.sort();
        let yaml = serde_saphyr::to_string(&SkipProbeAutoFile { targets: list })
            .map_err(|error| io::Error::other(format!("序列化自动跳过探测文件失败：{error}")))?;
        vague_common::fs::atomic_write_file(path, yaml.as_bytes())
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

fn load_auto_skip_targets(path: &PathBuf) -> HashSet<ProbeTarget> {
    let text = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return HashSet::new(),
        Err(error) => {
            crate::log::warning(format_args!(
                "读取自动跳过探测文件失败（{}），已回退空列表：{error}",
                path.display()
            ));
            return HashSet::new();
        }
    };
    let parsed: SkipProbeAutoFile = match serde_saphyr::from_str(&text) {
        Ok(file) => file,
        Err(error) => {
            crate::log::warning(format_args!(
                "解析自动跳过探测文件失败（{}），已回退空列表：{error}",
                path.display()
            ));
            return HashSet::new();
        }
    };
    parsed
        .targets
        .into_iter()
        .filter_map(|item| parse_auto_skip_entry(&item))
        .collect()
}

fn parse_auto_skip_entry(raw: &str) -> Option<ProbeTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ProbeTarget::Ip(ip.to_canonical()));
    }
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(ProbeTarget::Domain(normalized))
}

fn normalize_probe_target(target: ProbeTarget) -> Option<ProbeTarget> {
    match target {
        ProbeTarget::Domain(domain) => {
            let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            (!normalized.is_empty()).then_some(ProbeTarget::Domain(normalized))
        }
        ProbeTarget::Ip(ip) => Some(ProbeTarget::Ip(ip.to_canonical())),
    }
}

#[cfg(test)]
#[path = "skip_test.rs"]
mod tests;
