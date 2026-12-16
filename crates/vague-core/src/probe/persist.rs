use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::watch;

use super::detector::ProbeTarget;
use super::verify::TempProbeCoordinator;
use crate::routing::parser::{ParsedExpr, parse_classical_rule_line};
use crate::routing::ruleset::{parse_yaml_payload_lines, strip_utf8_bom};
use crate::routing::{ReloadTarget, RoutingEngine};

/// 默认写入 `data/rule.yaml` 的持久探测规则集名称。
pub const DEFAULT_PROBE_PROVIDER_NAME: &str = "probe_proxy";
/// 相对 `data/ruleset` 指向 `data/probe.yaml` 的规则集路径。
pub const PROBE_PROVIDER_REL_PATH: &str = "../probe.yaml";

#[derive(Serialize)]
struct ProbeRulesFile<'a> {
    payload: &'a [String],
}

/// 将验证通过的探测目标格式化为 classical 规则集单行条目（不限定端口）。
pub fn format_probe_rule(target: &ProbeTarget) -> Option<String> {
    match target {
        ProbeTarget::Domain(domain) => {
            let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            (!norm.is_empty()).then(|| format!("DOMAIN,{norm}"))
        }
        ProbeTarget::Ip(ip) => Some(match ip.to_canonical() {
            IpAddr::V4(v4) => format!("IP-CIDR,{v4}/32,no-resolve"),
            IpAddr::V6(v6) => format!("IP-CIDR6,{v6}/128,no-resolve"),
        }),
    }
}

/// 大小写不敏感避让已有 `rule-providers` 键名，生成不冲突的持久探测规则集名称。
pub fn pick_unique_provider_name<'a>(existing: impl IntoIterator<Item = &'a str>) -> String {
    let used: HashSet<String> = existing.into_iter().map(str::to_ascii_lowercase).collect();
    if !used.contains(&DEFAULT_PROBE_PROVIDER_NAME.to_ascii_lowercase()) {
        return DEFAULT_PROBE_PROVIDER_NAME.to_owned();
    }
    let mut index = 1_usize;
    loop {
        let candidate = format!("{DEFAULT_PROBE_PROVIDER_NAME}_{index}");
        if !used.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
        index += 1;
    }
}

/// 读取并解析 `data/probe.yaml` 中的有效 classical 规则列表；缺失或损坏时优雅降级为空列表。
pub fn load_valid_probe_rules(path: &Path) -> Vec<String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            crate::log::warning(format_args!(
                "读取持久探测规则文件失败（{}）：{error}",
                path.display()
            ));
            return Vec::new();
        }
    };
    let Ok(raw_text) = std::str::from_utf8(&bytes) else {
        crate::log::warning(format_args!(
            "持久探测规则文件不是有效 UTF-8（{}），已按空规则集处理",
            path.display()
        ));
        return Vec::new();
    };
    let lines = match parse_yaml_payload_lines(strip_utf8_bom(raw_text)) {
        Ok(lines) => lines,
        Err(error) => {
            crate::log::warning(format_args!(
                "解析持久探测规则文件失败（{}），已按空规则集处理：{error}",
                path.display()
            ));
            return Vec::new();
        }
    };
    dedup_valid_probe_lines(lines)
}

/// 判断 `data/probe.yaml` 是否包含至少一条有效持久探测规则。
pub fn has_valid_probe_rules(path: &Path) -> bool {
    !load_valid_probe_rules(path).is_empty()
}

fn dedup_valid_probe_lines(lines: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::with_capacity(lines.len());
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let Some(normalized) = normalize_valid_probe_line(&line) else {
            continue;
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn normalize_valid_probe_line(raw: &str) -> Option<String> {
    let expr = parse_classical_rule_line(raw)?;
    match expr {
        ParsedExpr::Domain(domain) => normalize_domain_entry("DOMAIN", &domain, raw),
        ParsedExpr::DomainSuffix(domain) => normalize_domain_entry("DOMAIN-SUFFIX", &domain, raw),
        ParsedExpr::IpCidr { net, no_resolve } => Some(format_ip_rule("IP-CIDR", net, no_resolve)),
        ParsedExpr::IpCidr6 { net, no_resolve } => {
            Some(format_ip_rule("IP-CIDR6", net, no_resolve))
        }
        _ => Some(raw.trim().to_owned()),
    }
}

fn normalize_domain_entry(kind: &str, domain: &str, raw: &str) -> Option<String> {
    if domain.contains(',') || domain.chars().any(char::is_whitespace) {
        crate::log::warning(format_args!("持久探测规则语法无效，已跳过：{raw}"));
        return None;
    }
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        crate::log::warning(format_args!("持久探测规则域名为空，已跳过：{raw}"));
        return None;
    }
    Some(format!("{kind},{norm}"))
}

fn format_ip_rule(kind: &str, net: ipnet::IpNet, no_resolve: bool) -> String {
    if no_resolve {
        format!("{kind},{net},no-resolve")
    } else {
        format!("{kind},{net}")
    }
}

/// 在 `data/rule.yaml` 文本头部幂等注入指向 `../probe.yaml` 的规则集与首条 `RULE-SET` 规则。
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
    if rules
        .first()
        .and_then(Value::as_str)
        .is_some_and(|line| is_rule_set_for(line, &provider_name))
    {
        rules[0] = Value::String(expected_rule);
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
    temp_probe: Weak<TempProbeCoordinator>,
    queue: Mutex<PersistQueueState>,
    busy_tx: watch::Sender<bool>,
    io_lock: Mutex<()>,
}

impl ProbeRulePersister {
    /// 创建持久探测规则落盘协调器。
    pub fn new(routing: RoutingEngine, temp_probe: Weak<TempProbeCoordinator>) -> Self {
        let (busy_tx, _) = watch::channel(false);
        Self {
            routing,
            temp_probe,
            queue: Mutex::new(PersistQueueState::default()),
            busy_tx,
            io_lock: Mutex::new(()),
        }
    }

    /// 入队已验证通过的探测目标，在后台串行写盘并热生效（无运行时则直接同步执行）。
    pub fn enqueue(self: &Arc<Self>, target: ProbeTarget) {
        let should_spawn = {
            let mut state = self
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let _io_guard = self
            .io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(probe_group) = self.routing.temp_probe_routes().probe_group() else {
            crate::log::warning(format_args!(
                "持久化探测规则跳过：当前无有效专属探测策略组（target={target}）"
            ));
            return;
        };
        let Some(rule_line) = format_probe_rule(target) else {
            return;
        };
        if !self.write_probe_rule(&rule_line) {
            return;
        }
        if !self.reload_or_inject_rule_yaml(&probe_group) {
            return;
        }
        if let Some(temp_probe) = self.temp_probe.upgrade() {
            temp_probe.remove_temp_route(target);
        }
    }

    fn write_probe_rule(&self, rule_line: &str) -> bool {
        let probe_path = &self.routing.paths().probe_yaml;
        let mut rules = load_valid_probe_rules(probe_path);
        if rules.iter().any(|existing| existing == rule_line) {
            return true;
        }
        rules.push(rule_line.to_owned());
        rules.sort();
        rules.dedup();
        let yaml = match serde_saphyr::to_string(&ProbeRulesFile { payload: &rules }) {
            Ok(yaml) => yaml,
            Err(error) => {
                crate::log::error(format_args!("序列化持久探测规则文件失败：{error}"));
                return false;
            }
        };
        if let Err(error) = vague_common::fs::atomic_write_file(probe_path, yaml.as_bytes()) {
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
            vague_common::fs::atomic_write_file(rule_yaml_path, next_yaml.as_bytes())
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

#[cfg(test)]
#[path = "persist_test.rs"]
mod tests;
