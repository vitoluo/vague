use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(any(target_os = "linux", test))]
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRng;
use rand::rngs::SysRng;

const TOKEN_BYTE_LENGTH: usize = 12;
const TOKEN_TEXT_LENGTH: usize = 16;

/// helper 参数解析和任务分发错误；错误内容不包含调用参数或 token。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperError {
    UnknownArgument,
    MissingArgument,
    DuplicateArgument,
    InvalidRole,
    InvalidTask,
    InvalidArgument,
    UnsupportedPlatform,
    EntropyUnavailable,
    IdentityUnavailable,
    RuntimeUnavailable,
    ControlSessionFailed,
    ElevationRequired,
    TaskStartFailed,
    TaskFailed,
}

impl fmt::Display for HelperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownArgument => "存在未知或不适用的固定参数",
            Self::MissingArgument => "缺少必要的固定参数",
            Self::DuplicateArgument => "固定参数重复",
            Self::InvalidRole => "helper 角色无效",
            Self::InvalidTask => "helper 任务无效",
            Self::InvalidArgument => "固定参数类型或格式无效",
            Self::UnsupportedPlatform => "当前平台不支持此 helper 任务",
            Self::EntropyUnavailable => "系统随机源不可用",
            Self::IdentityUnavailable => "读取当前用户身份失败",
            Self::RuntimeUnavailable => "helper 异步运行时创建失败",
            Self::ControlSessionFailed => "网络模块控制会话执行失败",
            Self::ElevationRequired => "提权模块任务需要管理员权限",
            Self::TaskStartFailed => "启动网络模块辅助进程失败",
            Self::TaskFailed => "固定 helper 任务执行失败",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for HelperError {}

/// 不实现 Debug、Display 或通用字符串转换的会话 token。
#[derive(Clone)]
pub struct SessionToken([u8; TOKEN_BYTE_LENGTH]);

impl SessionToken {
    /// 直接从操作系统随机源生成 96 位 token。
    pub fn generate() -> Result<Self, HelperError> {
        let mut system_rng = SysRng;
        Self::generate_with(|bytes| system_rng.try_fill_bytes(bytes))
    }

    /// 验证并解析命令行中的 16 字符 Base64URL 无填充 token。
    pub fn from_argument(value: &OsStr) -> Result<Self, HelperError> {
        let text = value.to_str().ok_or(HelperError::InvalidArgument)?;
        Self::from_text(text.as_bytes())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn read_stdin() -> Result<Self, HelperError> {
        Self::from_reader(io::stdin().lock())
    }

    #[cfg(any(target_os = "linux", test))]
    fn from_reader<R: Read>(reader: R) -> Result<Self, HelperError> {
        let mut input = Vec::with_capacity(TOKEN_TEXT_LENGTH + 1);
        reader
            .take((TOKEN_TEXT_LENGTH + 1) as u64)
            .read_to_end(&mut input)
            .map_err(|_| HelperError::InvalidArgument)?;
        Self::from_text(&input)
    }

    fn from_text(text: &[u8]) -> Result<Self, HelperError> {
        if text.len() != TOKEN_TEXT_LENGTH {
            return Err(HelperError::InvalidArgument);
        }
        let mut bytes = [0_u8; TOKEN_BYTE_LENGTH];
        let decoded = URL_SAFE_NO_PAD
            .decode_slice(text, &mut bytes)
            .map_err(|_| HelperError::InvalidArgument)?;
        if decoded != TOKEN_BYTE_LENGTH {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self(bytes))
    }

    /// 将 token 编码为后续固定 helper 启动参数。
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

    fn generate_with<F, E>(fill: F) -> Result<Self, HelperError>
    where
        F: FnOnce(&mut [u8]) -> Result<(), E>,
    {
        let mut bytes = [0; TOKEN_BYTE_LENGTH];
        fill(&mut bytes).map_err(|_| HelperError::EntropyUnavailable)?;
        Ok(Self(bytes))
    }
}

/// 仅接受一个路径 basename，不接受目录分隔符或路径片段。
#[derive(Clone)]
pub struct EndpointBasename(String);

impl EndpointBasename {
    /// 生成适用于 named pipe 和文件系统 socket 的随机 basename。
    pub fn generate() -> Result<Self, HelperError> {
        let mut bytes = [0; 16];
        let mut system_rng = SysRng;
        system_rng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| HelperError::EntropyUnavailable)?;
        Self::new(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn new(value: String) -> Result<Self, HelperError> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self(value))
    }

    fn parse(value: OsString) -> Result<Self, HelperError> {
        Self::new(
            value
                .into_string()
                .map_err(|_| HelperError::InvalidArgument)?,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Windows UI模块用户 SID；仅用于构造本机 named pipe 的访问控制。
#[derive(Clone)]
pub struct WindowsUserSid(String);

impl WindowsUserSid {
    pub fn new(value: String) -> Result<Self, HelperError> {
        let mut parts = value.split('-');
        let revision = parts.next();
        let revision_number = parts.next().and_then(|part| part.parse::<u8>().ok());
        let authority = parts.next().and_then(|part| part.parse::<u64>().ok());
        let sub_authorities: Vec<u32> = parts
            .map(|part| part.parse::<u32>())
            .collect::<Result<_, _>>()
            .map_err(|_| HelperError::InvalidArgument)?;

        if revision != Some("S")
            || revision_number != Some(1)
            || authority.is_none()
            || sub_authorities.is_empty()
            || sub_authorities.len() > 15
        {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self(value))
    }

    #[cfg(windows)]
    pub(super) fn from_verified(value: String) -> Self {
        Self(value)
    }

    fn parse(value: OsString) -> Result<Self, HelperError> {
        Self::new(
            value
                .into_string()
                .map_err(|_| HelperError::InvalidArgument)?,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 固定提权模块 UWP 任务的业务载荷和结果路径。
pub struct UwpTaskArgs {
    payload: String,
    result_path: PathBuf,
}

impl UwpTaskArgs {
    /// 校验十六进制 JSON 载荷和结果路径。
    pub fn new(payload: String, result_path: PathBuf) -> Result<Self, HelperError> {
        if payload.is_empty()
            || !payload.len().is_multiple_of(2)
            || !payload.bytes().all(|byte| byte.is_ascii_hexdigit())
            || result_path.as_os_str().is_empty()
        {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self {
            payload,
            result_path,
        })
    }

    pub fn payload(&self) -> &str {
        &self.payload
    }

    pub fn result_path(&self) -> &Path {
        &self.result_path
    }

    /// 将 UWP 任务转换为通用helper的固定提权模块参数。
    pub fn to_arguments(&self) -> Vec<OsString> {
        vec![
            OsString::from("--role"),
            OsString::from("elevation"),
            OsString::from("--task"),
            OsString::from("uwp"),
            OsString::from("--payload"),
            OsString::from(self.payload.as_str()),
            OsString::from("--result-path"),
            self.result_path.as_os_str().to_os_string(),
        ]
    }
}

///网络模块创建 Listener 所需的会话启动参数。
#[derive(Clone)]
pub struct NetworkModuleArgs {
    runtime_dir: Option<PathBuf>,
    basename: EndpointBasename,
    token: SessionToken,
    ui_user_sid: Option<WindowsUserSid>,
    data_dir: Option<PathBuf>,
}

impl NetworkModuleArgs {
    /// 为当前普通权限UI模块生成本会话端点、token 和平台访问参数。
    pub fn for_client() -> Result<Self, HelperError> {
        let basename = EndpointBasename::generate()?;
        let token = SessionToken::generate()?;

        #[cfg(target_os = "linux")]
        let runtime_dir = Some(
            std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
                .ok_or(HelperError::InvalidArgument)?,
        );
        #[cfg(target_os = "macos")]
        let runtime_dir = Some(std::env::temp_dir());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let ui_user_sid = None;

        #[cfg(target_os = "windows")]
        let (runtime_dir, ui_user_sid) = (None, Some(super::endpoint::current_user_sid()?));

        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        {
            Self::new(runtime_dir, basename, token, ui_user_sid)
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            Err(HelperError::UnsupportedPlatform)
        }
    }

    /// 在当前平台构造网络模块启动参数并校验平台所需字段。
    pub fn new(
        runtime_dir: Option<PathBuf>,
        basename: EndpointBasename,
        token: SessionToken,
        ui_user_sid: Option<WindowsUserSid>,
    ) -> Result<Self, HelperError> {
        match CURRENT_PLATFORM {
            TargetPlatform::Linux | TargetPlatform::MacOs => {
                if runtime_dir
                    .as_deref()
                    .is_none_or(|path| path.as_os_str().is_empty())
                    || ui_user_sid.is_some()
                {
                    return Err(HelperError::InvalidArgument);
                }
            }
            TargetPlatform::Windows => {
                if runtime_dir.is_some() || ui_user_sid.is_none() {
                    return Err(HelperError::InvalidArgument);
                }
            }
            TargetPlatform::Unsupported => return Err(HelperError::UnsupportedPlatform),
        }

        Ok(Self {
            runtime_dir,
            basename,
            token,
            ui_user_sid,
            data_dir: None,
        })
    }

    /// 为固定 helper 显式设置由UI模块选择的数据目录。
    pub fn with_data_dir(mut self, data_dir: PathBuf) -> Result<Self, HelperError> {
        if data_dir.as_os_str().is_empty() {
            return Err(HelperError::InvalidArgument);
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

    /// 将网络模块启动参数编码为可交给固定 helper 角色的 argv 项。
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
}

/// 固定提权模块任务；后续单元实现对应平台工作。
pub enum ElevationTask {
    StartNetworkModule(StartNetworkModuleArgs),
    Uwp(UwpTaskArgs),
}

/// 固定提权模块的 `start-network` 任务参数；Linux token 由继承的匿名 stdin 提供。
pub struct StartNetworkModuleArgs {
    runtime_dir: Option<PathBuf>,
    basename: EndpointBasename,
    token: Option<SessionToken>,
    ui_user_sid: Option<WindowsUserSid>,
    data_dir: Option<PathBuf>,
}

impl StartNetworkModuleArgs {
    fn from_bootstrap(args: NetworkModuleArgs) -> Self {
        Self {
            runtime_dir: args.runtime_dir,
            basename: args.basename,
            token: Some(args.token),
            ui_user_sid: args.ui_user_sid,
            data_dir: args.data_dir,
        }
    }

    fn from_linux_arguments(
        runtime_dir: PathBuf,
        basename: EndpointBasename,
        data_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            runtime_dir: Some(runtime_dir),
            basename,
            token: None,
            ui_user_sid: None,
            data_dir,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn needs_stdin_token(&self) -> bool {
        self.token.is_none()
    }

    pub(super) fn into_bootstrap(
        self,
        stdin_token: Option<SessionToken>,
    ) -> Result<NetworkModuleArgs, HelperError> {
        let token = self
            .token
            .or(stdin_token)
            .ok_or(HelperError::InvalidArgument)?;
        Ok(NetworkModuleArgs {
            runtime_dir: self.runtime_dir,
            basename: self.basename,
            token,
            ui_user_sid: self.ui_user_sid,
            data_dir: self.data_dir,
        })
    }
}

/// 角色解析完成后的固定命令。
pub enum HelperCommand {
    NetworkModule(NetworkModuleArgs),
    Elevation(ElevationTask),
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetPlatform {
    Windows,
    Linux,
    MacOs,
    Unsupported,
}

#[cfg(target_os = "windows")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::Windows;
#[cfg(target_os = "linux")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::Linux;
#[cfg(target_os = "macos")]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::MacOs;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
const CURRENT_PLATFORM: TargetPlatform = TargetPlatform::Unsupported;

/// 严格解析固定角色和任务参数，不回显未知参数值。
pub fn parse_from<I>(arguments: I) -> Result<HelperCommand, HelperError>
where
    I: IntoIterator<Item = OsString>,
{
    parse_for(arguments, CURRENT_PLATFORM)
}

fn parse_for<I>(arguments: I, platform: TargetPlatform) -> Result<HelperCommand, HelperError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut options = HashMap::new();
    let mut arguments = arguments.into_iter();
    while let Some(option) = arguments.next() {
        if !option.to_str().is_some_and(|value| value.starts_with("--")) {
            return Err(HelperError::UnknownArgument);
        }
        let value = arguments.next().ok_or(HelperError::MissingArgument)?;
        if options.insert(option, value).is_some() {
            return Err(HelperError::DuplicateArgument);
        }
    }

    let role = required(&mut options, "--role")?;
    match role.to_str() {
        Some("network") => {
            let bootstrap = bootstrap_args(&mut options, platform)?;
            reject_remaining(options)?;
            Ok(HelperCommand::NetworkModule(bootstrap))
        }
        Some("elevation") => {
            let task = required(&mut options, "--task")?;
            match task.to_str() {
                Some("start-network") => {
                    let start_network_module = start_network_module_args(&mut options, platform)?;
                    reject_remaining(options)?;
                    Ok(HelperCommand::Elevation(ElevationTask::StartNetworkModule(
                        start_network_module,
                    )))
                }
                Some("uwp") if platform == TargetPlatform::Windows => {
                    let payload = required(&mut options, "--payload")?
                        .into_string()
                        .map_err(|_| HelperError::InvalidArgument)?;
                    let result_path = PathBuf::from(required(&mut options, "--result-path")?);
                    let uwp = UwpTaskArgs::new(payload, result_path)?;
                    reject_remaining(options)?;
                    Ok(HelperCommand::Elevation(ElevationTask::Uwp(uwp)))
                }
                Some("uwp") => Err(HelperError::UnsupportedPlatform),
                _ => Err(HelperError::InvalidTask),
            }
        }
        _ => Err(HelperError::InvalidRole),
    }
}

fn required_non_empty_path(
    options: &mut HashMap<OsString, OsString>,
    flag: &'static str,
) -> Result<PathBuf, HelperError> {
    let value = required(options, flag)?;
    if value.is_empty() {
        return Err(HelperError::InvalidArgument);
    }
    Ok(PathBuf::from(value))
}

fn optional_non_empty_path(
    options: &mut HashMap<OsString, OsString>,
    flag: &str,
) -> Result<Option<PathBuf>, HelperError> {
    let Some(value) = options.remove(OsStr::new(flag)) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(HelperError::InvalidArgument);
    }
    Ok(Some(PathBuf::from(value)))
}

fn start_network_module_args(
    options: &mut HashMap<OsString, OsString>,
    platform: TargetPlatform,
) -> Result<StartNetworkModuleArgs, HelperError> {
    if platform == TargetPlatform::Linux {
        let basename = EndpointBasename::parse(required(options, "--basename")?)?;
        let runtime_dir = required_non_empty_path(options, "--runtime-dir")?;
        let data_dir = optional_non_empty_path(options, "--data-dir")?;
        Ok(StartNetworkModuleArgs::from_linux_arguments(
            runtime_dir,
            basename,
            data_dir,
        ))
    } else {
        bootstrap_args(options, platform).map(StartNetworkModuleArgs::from_bootstrap)
    }
}

fn bootstrap_args(
    options: &mut HashMap<OsString, OsString>,
    platform: TargetPlatform,
) -> Result<NetworkModuleArgs, HelperError> {
    let token = SessionToken::from_argument(&required(options, "--token")?)?;
    let basename = EndpointBasename::parse(required(options, "--basename")?)?;
    let (runtime_dir, ui_user_sid) = match platform {
        TargetPlatform::Linux | TargetPlatform::MacOs => (
            Some(required_non_empty_path(options, "--runtime-dir")?),
            None,
        ),
        TargetPlatform::Windows => {
            let sid = WindowsUserSid::parse(required(options, "--ui-user-sid")?)?;
            (None, Some(sid))
        }
        TargetPlatform::Unsupported => return Err(HelperError::UnsupportedPlatform),
    };
    let data_dir = optional_non_empty_path(options, "--data-dir")?;

    Ok(NetworkModuleArgs {
        runtime_dir,
        basename,
        token,
        ui_user_sid,
        data_dir,
    })
}

fn required(
    options: &mut HashMap<OsString, OsString>,
    name: &'static str,
) -> Result<OsString, HelperError> {
    options
        .remove(OsStr::new(name))
        .ok_or(HelperError::MissingArgument)
}

fn reject_remaining(options: HashMap<OsString, OsString>) -> Result<(), HelperError> {
    if options.is_empty() {
        Ok(())
    } else {
        Err(HelperError::UnknownArgument)
    }
}

#[cfg(test)]
#[path = "args_test.rs"]
mod tests;
