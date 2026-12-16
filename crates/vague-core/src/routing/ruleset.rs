use std::{
    collections::{HashMap, HashSet},
    fs,
    future::Future,
    io,
    path::{Component, Path, PathBuf},
    pin::Pin,
};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;

#[path = "ruleset_parse.rs"]
mod ruleset_parse;

pub use ruleset_parse::parse_ruleset_bytes;
pub(crate) use ruleset_parse::{parse_yaml_payload_lines, strip_utf8_bom};

use super::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::{
        CompiledExpr, DomainTrie, EvalContext, EvalOutcome, IpRangeSet, IpRangeSetBuilder,
        collect_expr_refs, compile_expr, eval_expr_outcome_with_options,
    },
    parser::{ParsedExpr, ParsedRuleProvider, RuleProviderType, RuleSetFormat},
};

/// 解析后的中间规则集内容。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedRuleSet {
    Domain(Vec<String>),
    IpCidr(Vec<IpNet>),
    Classical(Vec<ParsedExpr>),
}

impl ParsedRuleSet {
    /// 返回规则集有效条目数量。
    pub fn len(&self) -> usize {
        match self {
            Self::Domain(items) => items.len(),
            Self::IpCidr(items) => items.len(),
            Self::Classical(items) => items.len(),
        }
    }

    /// 判断规则集是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 收集 classical 规则集内引用的 `GEOSITE` 与 `GEOIP`。
    pub fn collect_refs(&self, geosites: &mut Vec<GeoSiteQuery>, geoips: &mut Vec<String>) {
        if let Self::Classical(exprs) = self {
            let mut ignored_rulesets = HashSet::new();
            for expr in exprs {
                collect_expr_refs(expr, geosites, geoips, &mut ignored_rulesets);
            }
        }
    }

    /// 编译规则集，供路由匹配快速执行。
    pub fn compile(&self, geodata: &GeoDataStore) -> CompiledRuleSet {
        match self {
            Self::Domain(patterns) => {
                let mut trie = DomainTrie::new();
                for pattern in patterns {
                    trie.insert_pattern(pattern);
                }
                CompiledRuleSet::Domain(trie)
            }
            Self::IpCidr(nets) => {
                let mut builder = IpRangeSetBuilder::new();
                for net in nets {
                    builder.insert_net(*net);
                }
                CompiledRuleSet::IpCidr(builder.finish())
            }
            Self::Classical(exprs) => {
                let empty_rulesets = HashMap::new();
                let compiled = exprs
                    .iter()
                    .filter_map(|expr| compile_expr(expr, geodata, &empty_rulesets))
                    .collect();
                CompiledRuleSet::Classical(compiled)
            }
        }
    }

    /// 判断规则集是否依赖 `GEOSITE` 或 `GEOIP`。
    pub(crate) fn uses_geodata(&self) -> bool {
        match self {
            Self::Domain(_) | Self::IpCidr(_) => false,
            Self::Classical(exprs) => exprs.iter().any(expr_uses_geodata),
        }
    }
}

fn expr_uses_geodata(expr: &ParsedExpr) -> bool {
    match expr {
        ParsedExpr::GeoSite(_) | ParsedExpr::GeoIp { .. } => true,
        ParsedExpr::And(children) | ParsedExpr::Or(children) => {
            children.iter().any(expr_uses_geodata)
        }
        ParsedExpr::Not(child) => expr_uses_geodata(child),
        _ => false,
    }
}

/// 编译后的可执行规则集。
#[derive(Clone)]
pub enum CompiledRuleSet {
    Domain(DomainTrie),
    IpCidr(IpRangeSet),
    Classical(Vec<CompiledExpr>),
}

impl CompiledRuleSet {
    /// 创建空规则集。
    pub fn empty() -> Self {
        Self::Domain(DomainTrie::new())
    }

    /// 返回规则集有效条目数量。
    pub fn len(&self) -> usize {
        match self {
            Self::Domain(trie) => trie.len(),
            Self::IpCidr(ranges) => ranges.len(),
            Self::Classical(rules) => rules.len(),
        }
    }

    /// 判断规则集是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 异步匹配规则集，支持由外层 `RULE-SET` 的 `no-resolve` 覆盖内部 IP 规则并传播不可用状态。
    pub fn matches<'a, 'b>(
        &'a self,
        ctx: &'a mut EvalContext<'b>,
        force_no_resolve: bool,
    ) -> Pin<Box<dyn Future<Output = EvalOutcome> + Send + 'a>> {
        Box::pin(async move {
            match self {
                Self::Domain(trie) => {
                    if ctx.input.domain.is_some_and(|domain| trie.matches(domain)) {
                        EvalOutcome::Matched
                    } else {
                        EvalOutcome::NoMatch
                    }
                }
                Self::IpCidr(ranges) => {
                    if ctx.input.dst_ip.is_none() && force_no_resolve {
                        return EvalOutcome::NoMatch;
                    }
                    let ips = ctx.resolve_ips_for_ip_rule(ranges.family_hint()).await;
                    if ips.iter().any(|ip| ranges.contains(*ip)) {
                        EvalOutcome::Matched
                    } else {
                        EvalOutcome::NoMatch
                    }
                }
                Self::Classical(rules) => {
                    let mut has_unavailable = false;
                    for rule in rules {
                        match eval_expr_outcome_with_options(rule, ctx, force_no_resolve).await {
                            EvalOutcome::Matched => return EvalOutcome::Matched,
                            EvalOutcome::NoMatch => {}
                            EvalOutcome::Unavailable => has_unavailable = true,
                        }
                    }
                    if has_unavailable {
                        EvalOutcome::Unavailable
                    } else {
                        EvalOutcome::NoMatch
                    }
                }
            }
        })
    }
}

/// 按 `ruleset_dir` 基准解析规则集本地路径。
///
/// - `file` 类型：绝对路径原样读取，相对路径解析为词法折叠后的 `ruleset_dir/<path>`。
/// - `http` 类型：禁止绝对路径或经 `..` 越界写入 `ruleset_dir` 之外；未填 `path` 时使用 URL 哈希命名。
pub fn resolve_provider_path(ruleset_dir: &Path, config: &ParsedRuleProvider) -> Result<PathBuf> {
    match config.provider_type {
        RuleProviderType::File => resolve_file_provider_path(ruleset_dir, config),
        RuleProviderType::Http => resolve_http_provider_path(ruleset_dir, config),
    }
}

fn resolve_file_provider_path(ruleset_dir: &Path, config: &ParsedRuleProvider) -> Result<PathBuf> {
    let raw = config
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("本地规则集 {} 缺少 path", config.name))?;
    if is_absolute_or_rooted(raw) {
        Ok(PathBuf::from(raw))
    } else {
        let rel = strip_dot_slash(raw);
        Ok(normalize_lexical_path(ruleset_dir.join(rel)))
    }
}

fn resolve_http_provider_path(ruleset_dir: &Path, config: &ParsedRuleProvider) -> Result<PathBuf> {
    if let Some(raw) = config
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if is_absolute_or_rooted(raw) {
            bail!("远程规则集 {} 不允许使用绝对路径：{raw}", config.name);
        }
        let normalized = raw.replace('\\', "/");
        let mut rel = PathBuf::new();
        for comp in Path::new(&normalized).components() {
            match comp {
                Component::Normal(part) => rel.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!("远程规则集 {} 路径禁止越界：{raw}", config.name);
                }
            }
        }
        if rel.as_os_str().is_empty() {
            bail!("远程规则集 {} 的 path 无效：{raw}", config.name);
        }
        Ok(ruleset_dir.join(rel))
    } else {
        let source = config.url.as_deref().unwrap_or(&config.name);
        let hash = blake3::hash(source.as_bytes());
        let hex_prefix = &hex::encode(hash.as_bytes())[..16];
        let sanitized = sanitize_file_stem(&config.name);
        let ext = match config.format {
            RuleSetFormat::Yaml => "yaml",
            RuleSetFormat::Text => "txt",
        };
        Ok(ruleset_dir.join(format!("{sanitized}-{hex_prefix}.{ext}")))
    }
}

/// 纯词法折叠路径中的 `.` 与 `..`，不访问文件系统。
pub(crate) fn normalize_lexical_path(path: PathBuf) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                stack.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => stack.push(comp),
            },
        }
    }
    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    out
}

fn is_absolute_or_rooted(raw: &str) -> bool {
    let path = Path::new(raw);
    if path.is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn strip_dot_slash(raw: &str) -> PathBuf {
    let normalized = raw.replace('\\', "/");
    let mut rel = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::CurDir => {}
            other => rel.push(other),
        }
    }
    rel
}

fn sanitize_file_stem(name: &str) -> String {
    let stem: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if stem.is_empty() {
        "ruleset".to_owned()
    } else {
        stem
    }
}

/// 从本地缓存文件读取并解析规则集，缺失或失败时返回带上下文的错误（不发起网络请求或写入）。
pub(crate) fn read_local_ruleset(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
) -> Result<ParsedRuleSet> {
    let path = resolve_provider_path(ruleset_dir, config)
        .with_context(|| format!("解析规则集 {} 本地路径失败", config.name))?;
    let bytes = fs::read(&path)
        .with_context(|| format!("读取本地规则集 {} 失败（{}）", config.name, path.display()))?;
    parse_ruleset_bytes(&bytes, config.behavior, config.format)
        .with_context(|| format!("解析本地规则集 {} 失败（{}）", config.name, path.display()))
}

/// 优先从本地缓存文件读取并解析规则集，不发起任何网络请求或写盘。
pub fn load_local_ruleset(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
) -> Option<ParsedRuleSet> {
    let path = match resolve_provider_path(ruleset_dir, config) {
        Ok(path) => path,
        Err(error) => {
            crate::log::warning(format_args!(
                "解析规则集 {} 本地路径失败：{error}",
                config.name
            ));
            return None;
        }
    };

    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            crate::log::warning(format_args!(
                "读取本地规则集 {} 失败（{}）：{error}",
                config.name,
                path.display()
            ));
            return None;
        }
    };

    match parse_ruleset_bytes(&bytes, config.behavior, config.format) {
        Ok(parsed) => Some(parsed),
        Err(error) => {
            crate::log::warning(format_args!(
                "解析本地规则集 {} 失败（{}）：{error}",
                config.name,
                path.display()
            ));
            None
        }
    }
}

#[cfg(test)]
#[path = "ruleset_test.rs"]
mod tests;
