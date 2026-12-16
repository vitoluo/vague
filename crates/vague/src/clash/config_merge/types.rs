use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use super::super::core::CoreError;

/// 仅允许受控运行时模块读取的敏感字符串。
#[derive(Clone)]
pub(crate) struct SensitiveString(Arc<str>);

impl SensitiveString {
    pub(crate) fn new(value: String) -> Result<Self, CoreError> {
        if value.trim().is_empty() {
            return Err(CoreError::Serialize);
        }
        Ok(Self(Arc::from(value)))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

/// 唯一允许写入核心运行配置的 SS2022 多用户条目；不实现 Debug 或 Display。
#[derive(Clone)]
pub(crate) struct ControlledUser {
    target: String,
    username: String,
    password: SensitiveString,
}

impl ControlledUser {
    pub(crate) fn new(
        target: String,
        username: String,
        password: SensitiveString,
    ) -> Result<Self, CoreError> {
        if target.trim().is_empty()
            || username.trim().is_empty()
            || !username.is_ascii()
            || username.chars().any(char::is_whitespace)
            || username.contains(',')
        {
            return Err(CoreError::Serialize);
        }
        Ok(Self {
            target,
            username,
            password,
        })
    }

    pub(crate) fn target(&self) -> &str {
        &self.target
    }

    pub(crate) fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn password(&self) -> &SensitiveString {
        &self.password
    }
}

/// 唯一允许写入核心运行配置的 SS2022 监听器；不实现 Debug 或 Display。
#[derive(Clone)]
pub(crate) struct ControlledListener {
    name: String,
    endpoint: SocketAddr,
    password: SensitiveString,
    users: Arc<[ControlledUser]>,
}

impl ControlledListener {
    /// 构造冷启动种子监听器（初始用户列表为空，合并配置时按目标集合补全）。
    pub(crate) fn new(
        name: String,
        endpoint: SocketAddr,
        password: SensitiveString,
    ) -> Result<Self, CoreError> {
        validate_listener_base(&name, endpoint, &password)?;
        Ok(Self {
            name,
            endpoint,
            password,
            users: Arc::from([]),
        })
    }

    /// 构造包含完整多用户映射的受控监听器。
    pub(crate) fn with_users(
        name: String,
        endpoint: SocketAddr,
        password: SensitiveString,
        users: Vec<ControlledUser>,
    ) -> Result<Self, CoreError> {
        validate_listener_base(&name, endpoint, &password)?;
        validate_listener_users(&users)?;
        Ok(Self {
            name,
            endpoint,
            password,
            users: Arc::from(users),
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub(crate) fn password(&self) -> &SensitiveString {
        &self.password
    }

    pub(crate) fn users(&self) -> &[ControlledUser] {
        &self.users
    }

    /// 构造仅存于内存的目标名称到 user_psk 映射。
    pub(crate) fn user_psks(&self) -> BTreeMap<String, String> {
        self.users
            .iter()
            .map(|user| {
                (
                    user.target().to_owned(),
                    user.password().expose().to_owned(),
                )
            })
            .collect()
    }
}

pub(super) fn decode_16byte_base64(value: &str) -> Result<(), CoreError> {
    let decoded = BASE64_STANDARD
        .decode(value)
        .map_err(|_| CoreError::Serialize)?;
    if decoded.len() != 16 {
        return Err(CoreError::Serialize);
    }
    Ok(())
}

pub(super) fn validate_listener_base(
    name: &str,
    endpoint: SocketAddr,
    _password: &SensitiveString,
) -> Result<(), CoreError> {
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(CoreError::Serialize);
    }
    if name.trim().is_empty() {
        return Err(CoreError::Serialize);
    }
    Ok(())
}

pub(super) fn validate_listener_users(users: &[ControlledUser]) -> Result<(), CoreError> {
    if users.is_empty() {
        return Err(CoreError::Serialize);
    }
    let mut targets = HashSet::with_capacity(users.len());
    let mut usernames = HashSet::with_capacity(users.len());
    let mut has_global = false;
    for user in users {
        if user.target() == "GLOBAL" {
            has_global = true;
        }
        if !targets.insert(user.target()) || !usernames.insert(user.username()) {
            return Err(CoreError::Serialize);
        }
    }
    if !has_global {
        return Err(CoreError::Serialize);
    }
    Ok(())
}

/// 独立回环控制 API 端点及 Bearer 凭据。
#[derive(Clone)]
pub(crate) struct ControllerEndpoint {
    address: SocketAddr,
    secret: SensitiveString,
}

impl ControllerEndpoint {
    pub(crate) fn new(address: SocketAddr, secret: SensitiveString) -> Result<Self, CoreError> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(CoreError::Serialize);
        }
        Ok(Self { address, secret })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn secret(&self) -> &SensitiveString {
        &self.secret
    }
}

/// 完整内存运行候选；含凭据的原文不实现 Debug 或 Display。
pub(crate) struct RuntimeCandidate {
    pub(super) runtime_dir: PathBuf,
    pub(super) rule_yaml_path: PathBuf,
    pub(super) rule_yaml: Arc<str>,
    pub(super) yaml: Arc<str>,
    pub(super) bootstrap_yaml: Arc<str>,
    pub(super) listener: Arc<ControlledListener>,
    pub(super) controller: Arc<ControllerEndpoint>,
    pub(super) expected_mode: Arc<str>,
    pub(super) expected_log_level: Arc<str>,
    pub(super) expected_ipv6: bool,
    pub(super) probe_group_name: Option<Arc<str>>,
    pub(super) probe_group_members: Arc<[String]>,
}

impl RuntimeCandidate {
    pub(crate) fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub(crate) fn rule_yaml_path(&self) -> &Path {
        &self.rule_yaml_path
    }

    pub(crate) fn rule_yaml(&self) -> &str {
        &self.rule_yaml
    }

    pub(crate) fn yaml(&self) -> &str {
        &self.yaml
    }

    pub(crate) fn bootstrap_yaml(&self) -> &str {
        &self.bootstrap_yaml
    }

    pub(crate) fn listener(&self) -> &Arc<ControlledListener> {
        &self.listener
    }

    pub(crate) fn controller(&self) -> &Arc<ControllerEndpoint> {
        &self.controller
    }

    pub(crate) fn expected_mode(&self) -> &str {
        &self.expected_mode
    }

    pub(crate) fn expected_log_level(&self) -> &str {
        &self.expected_log_level
    }

    pub(crate) fn expected_ipv6(&self) -> bool {
        self.expected_ipv6
    }

    pub(crate) fn probe_group_name(&self) -> Option<&str> {
        self.probe_group_name.as_deref()
    }

    pub(crate) fn first_probe_member(&self) -> Option<&str> {
        self.probe_group_members.first().map(String::as_str)
    }

    pub(crate) fn has_probe_member(&self, target: &str) -> bool {
        self.probe_group_members.iter().any(|member| member == target)
    }
}
