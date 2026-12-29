mod parse;
mod path;

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ipnet::IpNet;

use crate::parser::{ParsedExpr, ParsedRuleProvider};
pub use parse::{
    parse_ruleset_bytes, parse_ruleset_bytes_with_warnings, parse_yaml_payload_lines,
    parse_yaml_payload_lines_with_warnings, strip_utf8_bom,
};
pub use path::{normalize_lexical_path, resolve_provider_path};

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

    /// 判断规则集是否依赖 `GEOSITE` 或 `GEOIP`。
    pub fn uses_geodata(&self) -> bool {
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

enum ReadRulesetError {
    NotFound(PathBuf),
    Other(anyhow::Error),
}

fn resolve_and_read_ruleset(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<ParsedRuleSet, ReadRulesetError> {
    let path = resolve_provider_path(ruleset_dir, config)
        .with_context(|| format!("解析规则集 {} 本地路径失败", config.name))
        .map_err(ReadRulesetError::Other)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ReadRulesetError::NotFound(path));
        }
        Err(error) => {
            return Err(ReadRulesetError::Other(anyhow::Error::new(error).context(
                format!("读取本地规则集 {} 失败（{}）", config.name, path.display()),
            )));
        }
    };
    parse_ruleset_bytes_with_warnings(&bytes, config.behavior, config.format, on_warn)
        .with_context(|| format!("解析本地规则集 {} 失败（{}）", config.name, path.display()))
        .map_err(ReadRulesetError::Other)
}

/// 从本地缓存文件读取并解析规则集，缺失或失败时返回带上下文的错误（静默忽略解析告警）。
pub fn read_local_ruleset(ruleset_dir: &Path, config: &ParsedRuleProvider) -> Result<ParsedRuleSet> {
    read_local_ruleset_with_warnings(ruleset_dir, config, &mut |_| {})
}

/// 从本地缓存文件读取并解析规则集，并通过 `on_warn` 上报解析告警。
pub fn read_local_ruleset_with_warnings(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<ParsedRuleSet> {
    match resolve_and_read_ruleset(ruleset_dir, config, on_warn) {
        Ok(parsed) => Ok(parsed),
        Err(ReadRulesetError::NotFound(path)) => Err(anyhow::anyhow!(
            "读取本地规则集 {} 失败（{}）：文件不存在",
            config.name,
            path.display()
        )),
        Err(ReadRulesetError::Other(error)) => Err(error),
    }
}

/// 优先从本地缓存文件读取并解析规则集，不发起任何网络请求或写盘（静默忽略告警）。
pub fn load_local_ruleset(ruleset_dir: &Path, config: &ParsedRuleProvider) -> Option<ParsedRuleSet> {
    load_local_ruleset_with_warnings(ruleset_dir, config, &mut |_| {})
}

/// 优先从本地缓存文件读取并解析规则集，并通过 `on_warn` 上报告警。
pub fn load_local_ruleset_with_warnings(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<ParsedRuleSet> {
    match resolve_and_read_ruleset(ruleset_dir, config, on_warn) {
        Ok(parsed) => Some(parsed),
        Err(ReadRulesetError::NotFound(_)) => None,
        Err(ReadRulesetError::Other(error)) => {
            on_warn(format_args!("{error:#}"));
            None
        }
    }
}

#[cfg(test)]
#[path = "ruleset_test.rs"]
mod tests;
