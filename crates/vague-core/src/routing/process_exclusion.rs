use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::path::{Component, Path, PathBuf};

use unicase::UniCase;

/// 原始 TUN 流的传输协议。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

/// 原始应用 socket 的本地端点和原始目标端点。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FlowEndpoints {
    pub protocol: FlowProtocol,
    pub source: std::net::SocketAddr,
    pub destination: std::net::SocketAddr,
}

impl FlowEndpoints {
    /// 将 TCP 接收流的 peer 作为原始本地源，将 local 作为原始目标。
    pub fn from_tcp(peer_addr: std::net::SocketAddr, local_addr: std::net::SocketAddr) -> Self {
        Self {
            protocol: FlowProtocol::Tcp,
            source: peer_addr,
            destination: local_addr,
        }
    }

    /// 保留 UDP 关联的原始应用源和原始目标。
    pub fn from_udp(source: std::net::SocketAddr, destination: std::net::SocketAddr) -> Self {
        Self {
            protocol: FlowProtocol::Udp,
            source,
            destination,
        }
    }

    /// 对源与目标地址执行 IPv4-mapped IPv6 规范化，兼容双栈监听器回环地址。
    pub fn canonicalized(self) -> Self {
        Self {
            protocol: self.protocol,
            source: canonicalize_socket_addr(self.source),
            destination: canonicalize_socket_addr(self.destination),
        }
    }
}

fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(
                ip,
                v6.port(),
                v6.flowinfo(),
                v6.scope_id(),
            )),
        },
    }
}

/// 当前用户排除项和默认可执行路径的不可变索引。
#[derive(Clone, Debug, Default)]
pub struct ExclusionRules {
    names: HashSet<UniCase<String>>,
    /// 按文件名索引已规范化且大小写折叠后的绝对路径，避免每次流查询重复规范化。
    paths_by_name: HashMap<UniCase<String>, Vec<UniCase<String>>>,
}

impl ExclusionRules {
    /// 从本次配置快照创建规则；默认路径包含调用进程的实际可执行文件。
    pub fn from_snapshot(user_items: &[String], application_paths: &[PathBuf]) -> io::Result<Self> {
        let mut default_paths = application_paths.to_vec();
        default_paths.push(std::env::current_exe()?);
        Ok(Self::from_items(user_items, &default_paths))
    }

    /// 从 Clash 路径创建运行时规则，并自动加入当前进程路径（不再排除 UI 进程）。
    pub fn from_clash_and_self(user_items: &[String], clash_executable: &Path) -> io::Result<Self> {
        Self::from_snapshot(user_items, &[clash_executable.to_path_buf()])
    }

    /// 从用户项和调用方提供的默认可执行路径创建规则。
    pub fn from_items(user_items: &[String], default_paths: &[PathBuf]) -> Self {
        let mut rules = Self::default();
        for item in user_items {
            let path = Path::new(item);
            if path.is_absolute() {
                rules.insert_path(path);
            } else if is_single_file_name(path) {
                rules.names.insert(name_key(item));
            }
        }
        for path in default_paths {
            rules.insert_path(path);
        }
        rules
    }

    /// 返回规则是否为空；空规则不需要枚举 socket 或刷新进程。
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.paths_by_name.is_empty()
    }

    pub(crate) fn contains_name(&self, name: &str) -> bool {
        self.names.contains(&name_key(name))
    }

    pub(crate) fn matches_path(&self, executable: Option<&Path>) -> bool {
        let Some(actual_path) = executable.and_then(path_key) else {
            return false;
        };
        let Some(actual_name) = executable
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
        else {
            return false;
        };
        self.paths_by_name
            .get(&name_key(actual_name))
            .is_some_and(|candidates| candidates.contains(&actual_path))
    }

    fn insert_path(&mut self, path: &Path) {
        let Some(normalized_path) = path_key(path) else {
            return;
        };
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        if name.is_empty() {
            return;
        }
        self.paths_by_name
            .entry(name_key(name))
            .or_default()
            .push(normalized_path);
    }
}

fn is_single_file_name(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn name_key(name: &str) -> UniCase<String> {
    UniCase::new(name.to_owned())
}

fn path_key(path: &Path) -> Option<UniCase<String>> {
    if !path.is_absolute() {
        return None;
    }
    let path = path.to_str()?;
    Some(UniCase::new(normalize_path(path)))
}

#[cfg(windows)]
pub(crate) fn normalize_path(path: &str) -> String {
    let mut path = path.replace('\\', "/");
    if path
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("//?/UNC/"))
    {
        path = format!("//{}", path.get(8..).unwrap_or_default());
    } else if path
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("//?/"))
    {
        path = path.get(4..).unwrap_or_default().to_owned();
    }

    let (root, remainder) = if let Some(rest) = path.strip_prefix("//") {
        let mut parts = rest.split('/').filter(|part| !part.is_empty());
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        let root = format!("//{server}/{share}");
        (root, parts.collect::<Vec<_>>().join("/"))
    } else if path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.as_bytes().get(1) == Some(&b':')
    {
        let (drive, rest) = path.split_at(2);
        let remainder = rest.strip_prefix('/').unwrap_or(rest);
        (format!("{drive}/"), remainder.to_owned())
    } else {
        (String::new(), path)
    };
    let parts = normalize_path_parts(&remainder, '/');
    if root.ends_with('/') || parts.is_empty() {
        format!("{root}{}", parts.join("/"))
    } else {
        format!("{root}/{}", parts.join("/"))
    }
}

#[cfg(not(windows))]
pub(crate) fn normalize_path(path: &str) -> String {
    let parts = normalize_path_parts(path, '/');
    format!("/{}", parts.join("/"))
}

fn normalize_path_parts(path: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    for part in path.split(separator) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            value => parts.push(value.to_owned()),
        }
    }
    parts
}

#[cfg(test)]
#[path = "process_exclusion_test.rs"]
mod tests;
