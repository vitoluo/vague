use std::path::{Component, Path, PathBuf};

use anyhow::{Result, anyhow, bail};

use crate::parser::{ParsedRuleProvider, RuleProviderType, RuleSetFormat};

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
        Ok(normalize_lexical_path(
            ruleset_dir.join(raw.replace('\\', "/")),
        ))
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
pub fn normalize_lexical_path(path: PathBuf) -> PathBuf {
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
    let Some(&[drive, colon, ..]) = raw.as_bytes().first_chunk::<2>() else {
        return false;
    };
    drive.is_ascii_alphabetic() && colon == b':'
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
