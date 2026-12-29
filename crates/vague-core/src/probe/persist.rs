use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::watch;

use super::detector::{ProbeDetector, ProbeTarget};
use super::verify::TempProbeCoordinator;
use crate::routing::ruleset::strip_utf8_bom;
use crate::routing::{ReloadTarget, RoutingEngine};

const EXCLUDED_HOSTING_DOMAINS: &[&str] = &[
    "cloudfront.net",
    "googleapis.com",
    "amazonaws.com",
    "googleusercontent.com",
    "azureedge.net",
    "akamaiedge.net",
    "fastly.net",
    "github.io",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "appspot.com",
    "herokuapp.com",
    "firebaseapp.com",
    "web.app",
];

/// 默认写入 `data/rule.yaml` 的持久探测规则集名称。
pub use vague_rule::probe::{
    DEFAULT_PROBE_PROVIDER_NAME, PROBE_PROVIDER_REL_PATH, pick_unique_provider_name,
};

#[derive(Serialize)]
struct ProbeRulesFile<'a> {
    payload: &'a [String],
}

/// 将验证通过的探测目标格式化为 classical 规则集单行条目（不限定端口）。
pub fn format_probe_rule(target: &ProbeTarget) -> Option<String> {
    match target.clone().normalize()? {
        ProbeTarget::Domain(domain) => Some(format!("DOMAIN,{domain}")),
        ProbeTarget::Ip(ip) => Some(match ip {
            IpAddr::V4(v4) => format!("IP-CIDR,{v4}/32,no-resolve"),
            IpAddr::V6(v6) => format!("IP-CIDR6,{v6}/128,no-resolve"),
        }),
    }
}

/// 读取并解析 `data/ruleset/probe.yaml` 中的有效 classical 规则列表；缺失或损坏时优雅降级为空列表。
pub fn load_valid_probe_rules(path: &Path) -> Vec<String> {
    vague_rule::probe::load_valid_probe_rules_with_warnings(path, &mut crate::log::warning)
}

/// 判断 `data/ruleset/probe.yaml` 是否包含至少一条有效持久探测规则。
pub fn has_valid_probe_rules(path: &Path) -> bool {
    vague_rule::probe::has_valid_probe_rules_with_warnings(path, &mut crate::log::warning)
}

/// 在 `data/rule.yaml` 文本头部幂等注入指向 `probe.yaml` 的规则集与首条 `RULE-SET` 规则。
pub fn inject_probe_rule_into_yaml(rule_yaml: &str, probe_group: &str) -> Result<(String, String)> {
    let mut root = parse_rule_yaml_map(rule_yaml)?;
    let provider_name = {
        let providers = ensure_object_field(&mut root, "rule-providers")?;
        if let Some(existing) = find_probe_provider(providers) {
            existing
        } else {
            let name = pick_unique_provider_name(providers.keys().map(String::as_str));
            providers.insert(name.clone(), build_probe_provider_value());
            name
        }
    };
    let rules = ensure_array_field(&mut root, "rules")?;
    let expected_rule = format!("RULE-SET,{provider_name},{probe_group}");
    if let Some(first) = rules.first_mut()
        && first
            .as_str()
            .is_some_and(|line| is_rule_set_for(line, &provider_name))
    {
        *first = Value::String(expected_rule);
    } else {
        rules.insert(0, Value::String(expected_rule));
    }
    let serialized =
        serde_saphyr::to_string(&Value::Object(root)).context("序列化 rule.yaml 失败")?;
    Ok((serialized, provider_name))
}

fn parse_rule_yaml_map(rule_yaml: &str) -> Result<Map<String, Value>> {
    let trimmed = strip_utf8_bom(rule_yaml).trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_saphyr::from_str(trimmed).context("解析 rule.yaml 失败")?;
    match value {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(map),
        _ => bail!("rule.yaml 顶层结构必须是映射"),
    }
}

fn ensure_object_field<'a>(
    root: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>> {
    if root.get(key).is_none_or(Value::is_null) {
        root.insert(key.to_owned(), Value::Object(Map::new()));
    }
    root.get_mut(key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("rule.yaml 中 {key} 不是映射"))
}

fn ensure_array_field<'a>(root: &'a mut Map<String, Value>, key: &str) -> Result<&'a mut Vec<Value>> {
    if root.get(key).is_none_or(Value::is_null) {
        root.insert(key.to_owned(), Value::Array(Vec::new()));
    }
    root.get_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("rule.yaml 中 {key} 不是列表"))
}

fn find_probe_provider(providers: &Map<String, Value>) -> Option<String> {
    providers
        .iter()
        .find(|(_, value)| is_probe_provider(value))
        .map(|(name, _)| name.clone())
}

fn is_probe_provider(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let is_file = obj
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("file"));
    let is_classical = obj
        .get("behavior")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("classical"));
    let is_yaml = match obj.get("format") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("yaml"),
        _ => false,
    };
    let is_probe_path = obj.get("path").and_then(Value::as_str).is_some_and(|p| {
        let norm = p.trim().replace('\\', "/");
        norm.trim_start_matches("./") == PROBE_PROVIDER_REL_PATH
    });
    is_file && is_classical && is_yaml && is_probe_path
}

fn build_probe_provider_value() -> Value {
    serde_json::json!({
        "type": "file",
        "behavior": "classical",
        "format": "yaml",
        "path": PROBE_PROVIDER_REL_PATH,
    })
}

fn is_rule_set_for(line: &str, provider: &str) -> bool {
    let mut parts = line.splitn(3, ',');
    let (Some(kind), Some(name)) = (parts.next(), parts.next()) else {
        return false;
    };
    kind.trim().eq_ignore_ascii_case("RULE-SET") && name.trim() == provider
}

#[derive(Default)]
struct PersistQueueState {
    pending: VecDeque<ProbeTarget>,
    worker_running: bool,
}

/// 异步串行化落盘持久探测规则并热更新路由引擎的持久化协调器。
pub struct ProbeRulePersister {
    routing: RoutingEngine,
    probe: Arc<ProbeDetector>,
    temp_probe: Weak<TempProbeCoordinator>,
    queue: Mutex<PersistQueueState>,
    busy_tx: watch::Sender<bool>,
}

impl ProbeRulePersister {
    /// 创建持久探测规则落盘协调器。
    pub fn new(
        routing: RoutingEngine,
        probe: Arc<ProbeDetector>,
        temp_probe: Weak<TempProbeCoordinator>,
    ) -> Self {
        let (busy_tx, _) = watch::channel(false);
        Self {
            routing,
            probe,
            temp_probe,
            queue: Mutex::new(PersistQueueState::default()),
            busy_tx,
        }
    }

    /// 入队已验证通过的探测目标，在后台串行写盘并热生效（无运行时则直接同步执行）。
    pub fn enqueue(self: &Arc<Self>, target: ProbeTarget) {
        let should_spawn = {
            let mut state = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.pending.contains(&target) {
                state.pending.push_back(target);
            }
            if state.worker_running {
                false
            } else {
                state.worker_running = true;
                self.busy_tx.send_replace(true);
                true
            }
        };
        if !should_spawn {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let persister = Arc::clone(self);
                handle.spawn_blocking(move || persister.drain_queue());
            }
            Err(_) => self.drain_queue(),
        }
    }

    /// 等待当前在途全部持久规则落盘与重载任务完成。
    pub(crate) async fn wait_idle(&self) {
        let mut rx = self.busy_tx.subscribe();
        let _ = rx.wait_for(|busy| !*busy).await;
    }

    fn drain_queue(&self) {
        loop {
            let next = {
                let mut state = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(target) = state.pending.pop_front() else {
                    state.worker_running = false;
                    self.busy_tx.send_replace(false);
                    return;
                };
                target
            };
            self.persist_target(&next);
        }
    }

    fn persist_target(&self, target: &ProbeTarget) {
        let cfg = self.probe.config();
        if matches!(target, ProbeTarget::Ip(_)) && !cfg.persist_ip_rules {
            return;
        }
        let Some(probe_group) = self.routing.temp_probe_routes().probe_group() else {
            crate::log::warning(format_args!(
                "持久化探测规则跳过：当前无有效专属探测策略组（target={target}）"
            ));
            return;
        };
        let Some(rule_line) = format_probe_rule(target) else {
            return;
        };
        if !self.write_probe_rule(&rule_line, cfg.subdomain_aggregate_threshold) {
            return;
        }
        if !self.reload_or_inject_rule_yaml(&probe_group) {
            return;
        }
        if let Some(temp_probe) = self.temp_probe.upgrade() {
            temp_probe.remove_temp_route(target);
        }
    }

    fn write_probe_rule(&self, rule_line: &str, aggregate_threshold: u32) -> bool {
        let probe_path = &self.routing.paths().probe_yaml;
        let mut rules = load_valid_probe_rules(probe_path);
        if rules.iter().any(|existing| existing == rule_line) {
            return true;
        }
        rules.push(rule_line.to_owned());
        let rules = aggregate_and_sort_rules(rules, aggregate_threshold);
        let yaml = match serde_saphyr::to_string(&ProbeRulesFile { payload: &rules }) {
            Ok(yaml) => yaml,
            Err(error) => {
                crate::log::error(format_args!("序列化持久探测规则文件失败：{error}"));
                return false;
            }
        };
        if let Err(error) = vague_common::fs::atomic_write_file(probe_path, yaml.as_bytes(), None) {
            crate::log::error(format_args!(
                "写入持久探测规则文件失败（{}）：{error}",
                probe_path.display()
            ));
            return false;
        }
        true
    }

    fn reload_or_inject_rule_yaml(&self, probe_group: &str) -> bool {
        if let Some(provider) = self.routing.active_probe_ruleset_provider(probe_group) {
            if let Err(error) = self.routing.reload(ReloadTarget::RuleSet(vec![provider])) {
                crate::log::error(format_args!("热重载持久探测规则集失败：{error}"));
                return false;
            }
            return true;
        }
        let rule_yaml_path = &self.routing.paths().rule_yaml;
        let existing_yaml = match fs::read_to_string(rule_yaml_path) {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => {
                crate::log::error(format_args!(
                    "读取路由规则文件失败（{}）：{error}",
                    rule_yaml_path.display()
                ));
                return false;
            }
        };
        let next_yaml = match inject_probe_rule_into_yaml(&existing_yaml, probe_group) {
            Ok((yaml, _)) => yaml,
            Err(error) => {
                crate::log::error(format_args!("注入持久探测规则集失败：{error}"));
                return false;
            }
        };
        if let Err(error) =
            vague_common::fs::atomic_write_file(rule_yaml_path, next_yaml.as_bytes(), None)
        {
            crate::log::error(format_args!(
                "写入路由规则文件失败（{}）：{error}",
                rule_yaml_path.display()
            ));
            return false;
        }
        if let Err(error) = self.routing.reload(ReloadTarget::All) {
            crate::log::error(format_args!("重载路由规则文件失败：{error}"));
            return false;
        }
        true
    }
}

fn etld_plus_one(domain: &str) -> String {
    use psl::Psl;
    psl::List
        .domain(domain.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map_or_else(|| domain.to_owned(), str::to_owned)
}

fn is_excluded_parent(parent: &str) -> bool {
    use psl::Psl;
    EXCLUDED_HOSTING_DOMAINS.contains(&parent)
        || psl::List
            .suffix(parent.as_bytes())
            .is_some_and(|s| s.as_bytes() == parent.as_bytes())
}

fn is_strict_subdomain_of(domain: &str, suffix: &str) -> bool {
    domain.len() > suffix.len()
        && domain.ends_with(suffix)
        && domain.as_bytes().get(domain.len() - suffix.len() - 1) == Some(&b'.')
}

fn aggregate_and_sort_rules(rules: Vec<String>, threshold: u32) -> Vec<String> {
    let mut suffixes = HashSet::new();
    let mut exacts = HashSet::new();
    let mut ips = Vec::new();
    let mut others = Vec::new();
    for line in rules {
        if let Some(domain) = line.strip_prefix("DOMAIN-SUFFIX,") {
            suffixes.insert(domain.to_owned());
        } else if let Some(domain) = line.strip_prefix("DOMAIN,") {
            exacts.insert(domain.to_owned());
        } else if line.starts_with("IP-CIDR,") || line.starts_with("IP-CIDR6,") {
            ips.push(line);
        } else {
            others.push(line);
        }
    }
    if threshold >= 2 {
        aggregate_subdomains(&mut suffixes, &mut exacts, threshold as usize);
    }
    let mut domain_entries: Vec<(String, bool, String)> = suffixes
        .into_iter()
        .map(|d| (etld_plus_one(&d), false, d))
        .chain(exacts.into_iter().map(|d| (etld_plus_one(&d), true, d)))
        .collect();
    domain_entries.sort();
    ips.sort();
    ips.dedup();
    others.sort();
    others.dedup();
    let mut out = Vec::with_capacity(domain_entries.len() + ips.len() + others.len());
    for (_, is_exact, domain) in domain_entries {
        if is_exact {
            out.push(format!("DOMAIN,{domain}"));
        } else {
            out.push(format!("DOMAIN-SUFFIX,{domain}"));
        }
    }
    out.extend(ips);
    out.extend(others);
    out
}

fn prune_covered(suffixes: &mut HashSet<String>, exacts: &mut HashSet<String>) {
    let snapshot: Vec<String> = suffixes.iter().cloned().collect();
    exacts.retain(|d| !snapshot.iter().any(|s| d == s || is_strict_subdomain_of(d, s)));
    suffixes.retain(|d| !snapshot.iter().any(|s| is_strict_subdomain_of(d, s)));
}

fn aggregate_subdomains(
    suffixes: &mut HashSet<String>,
    exacts: &mut HashSet<String>,
    threshold: usize,
) {
    prune_covered(suffixes, exacts);
    loop {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for domain in exacts.iter().chain(suffixes.iter()) {
            let Some((_, parent)) = domain.split_once('.') else {
                continue;
            };
            if is_excluded_parent(parent) {
                continue;
            }
            *counts.entry(parent.to_owned()).or_insert(0) += 1;
        }
        let Some((chosen, _)) = counts
            .into_iter()
            .filter(|(_, count)| *count >= threshold)
            .max_by(|a, b| {
                let da = a.0.bytes().filter(|&ch| ch == b'.').count();
                let db = b.0.bytes().filter(|&ch| ch == b'.').count();
                da.cmp(&db).then_with(|| b.0.cmp(&a.0))
            })
        else {
            break;
        };
        exacts.retain(|d| d != &chosen && !is_strict_subdomain_of(d, &chosen));
        suffixes.retain(|d| !is_strict_subdomain_of(d, &chosen));
        suffixes.insert(chosen);
    }
}

#[cfg(test)]
#[path = "persist_test.rs"]
mod tests;
