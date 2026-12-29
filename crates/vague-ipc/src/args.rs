use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRng;
use rand::rngs::SysRng;

const TOKEN_BYTE_LENGTH: usize = 12;
const TOKEN_TEXT_LENGTH: usize = 16;

/// 本地会话启动参数与身份校验错误；错误内容不包含调用参数或 token。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionArgsError {
    UnknownArgument,
    MissingArgument,
    DuplicateArgument,
    InvalidArgument,
    EntropyUnavailable,
    IdentityUnavailable,
}

impl fmt::Display for SessionArgsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownArgument => "存在未知或不适用的固定参数",
            Self::MissingArgument => "缺少必要的固定参数",
            Self::DuplicateArgument => "固定参数重复",
            Self::InvalidArgument => "固定参数类型或格式无效",
            Self::EntropyUnavailable => "系统随机源不可用",
            Self::IdentityUnavailable => "读取当前用户身份失败",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for SessionArgsError {}

/// 不实现 Debug、Display 或通用字符串转换的会话 token。
#[derive(Clone)]
pub struct SessionToken([u8; TOKEN_BYTE_LENGTH]);

impl SessionToken {
    /// 直接从操作系统随机源生成 96 位 token。
    pub fn generate() -> Result<Self, SessionArgsError> {
        let mut system_rng = SysRng;
        Self::generate_with(|bytes| system_rng.try_fill_bytes(bytes))
    }

    /// 验证并解析命令行中的 16 字符 Base64URL 无填充 token。
    pub fn from_argument(value: &OsStr) -> Result<Self, SessionArgsError> {
        let text = value.to_str().ok_or(SessionArgsError::InvalidArgument)?;
        Self::from_text(text.as_bytes())
    }

    fn from_text(text: &[u8]) -> Result<Self, SessionArgsError> {
        if text.len() != TOKEN_TEXT_LENGTH {
            return Err(SessionArgsError::InvalidArgument);
        }
        let mut bytes = [0_u8; TOKEN_BYTE_LENGTH];
        URL_SAFE_NO_PAD
            .decode_slice(text, &mut bytes)
            .map_err(|_| SessionArgsError::InvalidArgument)?;
        Ok(Self(bytes))
    }

    /// 将 token 编码为后续固定启动参数。
    pub fn to_argument(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// 比较两个 token 的字节内容。
    pub fn matches(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
    }

    fn generate_with<F, E>(fill: F) -> Result<Self, SessionArgsError>
    where
        F: FnOnce(&mut [u8]) -> Result<(), E>,
    {
        let mut bytes = [0; TOKEN_BYTE_LENGTH];
        fill(&mut bytes).map_err(|_| SessionArgsError::EntropyUnavailable)?;
        Ok(Self(bytes))
    }
}

/// 仅接受一个路径 basename，不接受目录分隔符或路径片段。
#[derive(Clone)]
pub struct EndpointBasename(String);

impl EndpointBasename {
    /// 生成适用于 named pipe 和文件系统 socket 的随机 basename。
    pub fn generate() -> Result<Self, SessionArgsError> {
        let mut bytes = [0; 16];
        let mut system_rng = SysRng;
        system_rng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| SessionArgsError::EntropyUnavailable)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub fn new(value: String) -> Result<Self, SessionArgsError> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(SessionArgsError::InvalidArgument);
        }
        Ok(Self(value))
    }

    fn parse(value: OsString) -> Result<Self, SessionArgsError> {
        Self::new(
            value
                .into_string()
                .map_err(|_| SessionArgsError::InvalidArgument)?,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Windows UI 模块用户 SID；仅用于构造本机 named pipe 的访问控制。
#[derive(Clone)]
pub struct WindowsUserSid(String);

impl WindowsUserSid {
    pub fn new(value: String) -> Result<Self, SessionArgsError> {
        let mut parts = value.split('-');
        let revision = parts.next();
        let revision_number = parts.next().and_then(|part| part.parse::<u8>().ok());
        let authority = parts.next().and_then(|part| part.parse::<u64>().ok());
        let sub_authorities: Vec<u32> = parts
            .map(str::parse::<u32>)
            .collect::<Result<_, _>>()
            .map_err(|_| SessionArgsError::InvalidArgument)?;

        if revision != Some("S")
            || revision_number != Some(1)
            || authority.is_none()
            || sub_authorities.is_empty()
            || sub_authorities.len() > 15
        {
            return Err(SessionArgsError::InvalidArgument);
        }
        Ok(Self(value))
    }

    #[cfg(all(windows, any(feature = "client", feature = "server")))]
    pub(crate) fn from_verified(value: String) -> Self {
        Self(value)
    }

    fn parse(value: OsString) -> Result<Self, SessionArgsError> {
        Self::new(
            value
                .into_string()
                .map_err(|_| SessionArgsError::InvalidArgument)?,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 网络模块创建监听端点所需的会话启动参数。
#[derive(Clone)]
pub struct NetworkModuleArgs {
    runtime_dir: Option<PathBuf>,
    basename: EndpointBasename,
    token: SessionToken,
    ui_user_sid: Option<WindowsUserSid>,
    data_dir: Option<PathBuf>,
}

impl NetworkModuleArgs {
    /// 为当前普通权限 UI 模块生成本会话端点、token 和平台访问参数。
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn for_client() -> Result<Self, SessionArgsError> {
        let basename = EndpointBasename::generate()?;
        let token = SessionToken::generate()?;

        #[cfg(target_os = "linux")]
        let runtime_dir = Some(
            std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
                .ok_or(SessionArgsError::InvalidArgument)?,
        );
        #[cfg(target_os = "macos")]
        let runtime_dir = {
            let temp = std::env::temp_dir();
            if temp.as_os_str().is_empty() {
                return Err(SessionArgsError::InvalidArgument);
            }
            Some(temp)
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let ui_user_sid = None;

        #[cfg(target_os = "windows")]
        let (runtime_dir, ui_user_sid) = (None, Some(crate::endpoint::current_user_sid()?));

        Ok(Self {
            runtime_dir,
            basename,
            token,
            ui_user_sid,
            data_dir: None,
        })
    }

    /// 在当前平台构造网络模块启动参数并校验平台所需字段。
    #[cfg(any(test, feature = "integration-tests"))]
    pub fn new(
        runtime_dir: Option<PathBuf>,
        basename: EndpointBasename,
        token: SessionToken,
        ui_user_sid: Option<WindowsUserSid>,
    ) -> Result<Self, SessionArgsError> {
        match CURRENT_PLATFORM {
            TargetPlatform::Linux | TargetPlatform::MacOs => {
                if runtime_dir
                    .as_deref()
                    .is_none_or(|path| path.as_os_str().is_empty())
                    || ui_user_sid.is_some()
                {
                    return Err(SessionArgsError::InvalidArgument);
                }
            }
            TargetPlatform::Windows => {
                if runtime_dir.is_some() || ui_user_sid.is_none() {
                    return Err(SessionArgsError::InvalidArgument);
                }
            }
        }

        Ok(Self {
            runtime_dir,
            basename,
            token,
            ui_user_sid,
            data_dir: None,
        })
    }

    /// 显式设置由 UI 模块选择的数据目录。
    pub fn with_data_dir(mut self, data_dir: PathBuf) -> Result<Self, SessionArgsError> {
        if data_dir.as_os_str().is_empty() {
            return Err(SessionArgsError::InvalidArgument);
        }
        self.data_dir = Some(data_dir);
        Ok(self)
    }

    pub fn runtime_dir(&self) -> Option<&Path> {
        self.runtime_dir.as_deref()
    }

    pub fn basename(&self) -> &EndpointBasename {
        &self.basename
    }

    pub fn token(&self) -> &SessionToken {
        &self.token
    }

    pub fn ui_user_sid(&self) -> Option<&WindowsUserSid> {
        self.ui_user_sid.as_ref()
    }

    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// 将网络模块启动参数编码为固定 argv 项。
    pub fn to_arguments(&self) -> Vec<OsString> {
        let mut arguments = Vec::with_capacity(10);
        if let Some(runtime_dir) = &self.runtime_dir {
            arguments.push(OsString::from("--runtime-dir"));
            arguments.push(runtime_dir.as_os_str().to_os_string());
        }
        arguments.push(OsString::from("--basename"));
        arguments.push(OsString::from(self.basename.as_str()));
        arguments.push(OsString::from("--token"));
        arguments.push(OsString::from(self.token.to_argument()));
        if let Some(sid) = &self.ui_user_sid {
            arguments.push(OsString::from("--ui-user-sid"));
            arguments.push(OsString::from(sid.as_str()));
        }
        if let Some(data_dir) = &self.data_dir {
            arguments.push(OsString::from("--data-dir"));
            arguments.push(data_dir.as_os_str().to_os_string());
        }
        arguments
    }

    /// 严格解析固定网络模块启动参数（不含 `--role`），不回显未知参数值。
    pub fn parse_from<I>(arguments: I) -> Result<Self, SessionArgsError>
    where
        I: IntoIterator<Item = OsString>,
    {
        parse_for(arguments, CURRENT_PLATFORM)
    }
}

#[allow(dead_code, reason = "枚举完整列举三端变体，跨平台编译时仅使用当前目标变体")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetPlatform {
    Windows,
    Linux,
    MacOs,
}

#[cfg(target_os = "windows")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::Windows;
#[cfg(target_os = "linux")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::Linux;
#[cfg(target_os = "macos")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::MacOs;

fn parse_for<I>(arguments: I, platform: TargetPlatform) -> Result<NetworkModuleArgs, SessionArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut options = HashMap::new();
    let mut arguments = arguments.into_iter();
    while let Some(option) = arguments.next() {
        if !option.to_str().is_some_and(|value| value.starts_with("--")) {
            return Err(SessionArgsError::UnknownArgument);
        }
        let value = arguments.next().ok_or(SessionArgsError::MissingArgument)?;
        if options.insert(option, value).is_some() {
            return Err(SessionArgsError::DuplicateArgument);
        }
    }

    let token = SessionToken::from_argument(&required(&mut options, "--token")?)?;
    let basename = EndpointBasename::parse(required(&mut options, "--basename")?)?;
    let (runtime_dir, ui_user_sid) = match platform {
        TargetPlatform::Linux | TargetPlatform::MacOs => (
            Some(required_non_empty_path(&mut options, "--runtime-dir")?),
            None,
        ),
        TargetPlatform::Windows => {
            let sid = WindowsUserSid::parse(required(&mut options, "--ui-user-sid")?)?;
            (None, Some(sid))
        }
    };
    let data_dir = optional_non_empty_path(&mut options, "--data-dir")?;
    reject_remaining(options)?;

    Ok(NetworkModuleArgs {
        runtime_dir,
        basename,
        token,
        ui_user_sid,
        data_dir,
    })
}

fn required_non_empty_path(
    options: &mut HashMap<OsString, OsString>,
    flag: &'static str,
) -> Result<PathBuf, SessionArgsError> {
    let value = required(options, flag)?;
    if value.is_empty() {
        return Err(SessionArgsError::InvalidArgument);
    }
    Ok(PathBuf::from(value))
}

fn optional_non_empty_path(
    options: &mut HashMap<OsString, OsString>,
    flag: &str,
) -> Result<Option<PathBuf>, SessionArgsError> {
    let Some(value) = options.remove(OsStr::new(flag)) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(SessionArgsError::InvalidArgument);
    }
    Ok(Some(PathBuf::from(value)))
}

fn required(
    options: &mut HashMap<OsString, OsString>,
    name: &'static str,
) -> Result<OsString, SessionArgsError> {
    options
        .remove(OsStr::new(name))
        .ok_or(SessionArgsError::MissingArgument)
}

fn reject_remaining(options: HashMap<OsString, OsString>) -> Result<(), SessionArgsError> {
    if options.is_empty() {
        Ok(())
    } else {
        Err(SessionArgsError::UnknownArgument)
    }
}

#[cfg(test)]
#[path = "args_test.rs"]
mod tests;
