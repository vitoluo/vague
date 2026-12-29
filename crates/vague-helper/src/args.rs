use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
#[cfg(target_os = "linux")]
use std::io::{self, Read};
use std::path::PathBuf;

const TOKEN_TEXT_LENGTH: usize = 16;

/// 提权 helper 参数解析与任务执行错误；参数错误不包含调用参数或 token。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HelperError {
    UnknownArgument,
    MissingArgument,
    DuplicateArgument,
    InvalidTask,
    InvalidArgument,
    #[cfg(not(windows))]
    UnsupportedPlatform,
    ElevationRequired,
    TaskStartFailed(String),
    #[cfg(windows)]
    UwpFailed { code: u8, reason: String },
}

impl HelperError {
    pub(crate) fn exit_code(&self) -> std::process::ExitCode {
        match self {
            #[cfg(windows)]
            Self::UwpFailed { code, .. } => std::process::ExitCode::from(*code),
            _ => std::process::ExitCode::FAILURE,
        }
    }
}

impl fmt::Display for HelperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownArgument => formatter.write_str("存在未知或不适用的固定参数"),
            Self::MissingArgument => formatter.write_str("缺少必要的固定参数"),
            Self::DuplicateArgument => formatter.write_str("固定参数重复"),
            Self::InvalidTask => formatter.write_str("helper 任务无效"),
            Self::InvalidArgument => formatter.write_str("固定参数类型或格式无效"),
            #[cfg(not(windows))]
            Self::UnsupportedPlatform => formatter.write_str("当前平台不支持此 helper 任务"),
            Self::ElevationRequired => formatter.write_str("提权模块任务需要管理员权限"),
            Self::TaskStartFailed(reason) => write!(formatter, "启动网络模块进程失败：{reason}"),
            #[cfg(windows)]
            Self::UwpFailed { code, reason } => {
                write!(formatter, "UWP 任务执行失败（退出码 {code}）：{reason}")
            }
        }
    }
}

impl std::error::Error for HelperError {}

/// 不实现 Debug、Display 的会话 token 文本载体。
#[derive(Clone)]
pub(crate) struct TokenText(String);

impl TokenText {
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn from_argument(value: &OsStr) -> Result<Self, HelperError> {
        let text = value.to_str().ok_or(HelperError::InvalidArgument)?;
        Self::from_bytes(text.as_bytes())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_stdin() -> Result<Self, HelperError> {
        Self::from_reader(io::stdin().lock())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_reader<R: Read>(reader: R) -> Result<Self, HelperError> {
        let mut input = Vec::with_capacity(TOKEN_TEXT_LENGTH + 1);
        reader
            .take((TOKEN_TEXT_LENGTH + 1) as u64)
            .read_to_end(&mut input)
            .map_err(|_| HelperError::InvalidArgument)?;
        Self::from_bytes(&input)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, HelperError> {
        if bytes.len() != TOKEN_TEXT_LENGTH
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(HelperError::InvalidArgument);
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| HelperError::InvalidArgument)?
            .to_owned();
        Ok(Self(text))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 仅接受一个路径 basename，不接受目录分隔符或路径片段。
#[derive(Clone)]
pub(crate) struct EndpointBasename(String);

impl EndpointBasename {
    fn parse(value: OsString) -> Result<Self, HelperError> {
        let text = value
            .into_string()
            .map_err(|_| HelperError::InvalidArgument)?;
        if text.is_empty()
            || text.len() > 128
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self(text))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Windows UI 用户 SID；仅用于传给 `vague-core` 构造命名管道 ACL。
#[cfg(windows)]
#[derive(Clone)]
pub(crate) struct WindowsUserSid(String);

#[cfg(windows)]
impl WindowsUserSid {
    fn parse(value: OsString) -> Result<Self, HelperError> {
        let text = value
            .into_string()
            .map_err(|_| HelperError::InvalidArgument)?;
        let mut parts = text.split('-');
        let revision = parts.next();
        let revision_number = parts.next().and_then(|part| part.parse::<u8>().ok());
        let authority = parts.next().and_then(|part| part.parse::<u64>().ok());
        let sub_authorities: Vec<u32> = parts
            .map(str::parse::<u32>)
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
        Ok(Self(text))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// `start-core` 任务参数；Linux 下 token 由匿名 stdin 提供。
pub(crate) struct StartCoreArgs {
    #[cfg(unix)]
    runtime_dir: PathBuf,
    basename: EndpointBasename,
    #[cfg(not(target_os = "linux"))]
    token: TokenText,
    #[cfg(windows)]
    ui_user_sid: WindowsUserSid,
    data_dir: Option<PathBuf>,
}

impl StartCoreArgs {
    #[cfg(target_os = "linux")]
    pub(crate) fn to_core_arguments(&self, token: &TokenText) -> Vec<OsString> {
        self.build_core_arguments(token)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn to_core_arguments(&self) -> Vec<OsString> {
        self.build_core_arguments(&self.token)
    }

    fn build_core_arguments(&self, token: &TokenText) -> Vec<OsString> {
        let mut arguments = Vec::with_capacity(10);
        #[cfg(unix)]
        {
            arguments.push(OsString::from("--runtime-dir"));
            arguments.push(self.runtime_dir.as_os_str().to_os_string());
        }
        arguments.push(OsString::from("--basename"));
        arguments.push(OsString::from(self.basename.as_str()));
        arguments.push(OsString::from("--token"));
        arguments.push(OsString::from(token.as_str()));
        #[cfg(windows)]
        {
            arguments.push(OsString::from("--ui-user-sid"));
            arguments.push(OsString::from(self.ui_user_sid.as_str()));
        }
        if let Some(data_dir) = &self.data_dir {
            arguments.push(OsString::from("--data-dir"));
            arguments.push(data_dir.as_os_str().to_os_string());
        }
        arguments
    }
}

/// Windows 提权 UWP 任务的业务载荷。
#[cfg(windows)]
pub(crate) struct UwpTaskArgs {
    payload: String,
}

#[cfg(windows)]
impl UwpTaskArgs {
    fn new(payload: String) -> Result<Self, HelperError> {
        if payload.is_empty() {
            return Err(HelperError::InvalidArgument);
        }
        Ok(Self { payload })
    }

    pub(crate) fn payload(&self) -> &str {
        &self.payload
    }
}

pub(crate) enum ElevationTask {
    StartCore(StartCoreArgs),
    #[cfg(windows)]
    Uwp(UwpTaskArgs),
}

/// 严格解析固定提权白名单任务参数。
pub(crate) fn parse_from<I>(arguments: I) -> Result<ElevationTask, HelperError>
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

    let task = required(&mut options, "--task")?;
    match task.to_str() {
        Some("start-core") => {
            let start_core = parse_start_core_args(&mut options)?;
            reject_remaining(options)?;
            Ok(ElevationTask::StartCore(start_core))
        }
        #[cfg(windows)]
        Some("uwp") => {
            let payload = required(&mut options, "--payload")?
                .into_string()
                .map_err(|_| HelperError::InvalidArgument)?;
            let uwp = UwpTaskArgs::new(payload)?;
            reject_remaining(options)?;
            Ok(ElevationTask::Uwp(uwp))
        }
        #[cfg(not(windows))]
        Some("uwp") => Err(HelperError::UnsupportedPlatform),
        _ => Err(HelperError::InvalidTask),
    }
}

fn parse_start_core_args(
    options: &mut HashMap<OsString, OsString>,
) -> Result<StartCoreArgs, HelperError> {
    let basename = EndpointBasename::parse(required(options, "--basename")?)?;
    let data_dir = optional_non_empty_path(options, "--data-dir")?;
    #[cfg(unix)]
    let runtime_dir = required_non_empty_path(options, "--runtime-dir")?;
    #[cfg(not(target_os = "linux"))]
    let token = TokenText::from_argument(&required(options, "--token")?)?;
    #[cfg(windows)]
    let ui_user_sid = WindowsUserSid::parse(required(options, "--ui-user-sid")?)?;
    Ok(StartCoreArgs {
        #[cfg(unix)]
        runtime_dir,
        basename,
        #[cfg(not(target_os = "linux"))]
        token,
        #[cfg(windows)]
        ui_user_sid,
        data_dir,
    })
}

#[cfg(unix)]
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
