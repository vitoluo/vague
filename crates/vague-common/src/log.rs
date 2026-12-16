use chrono::{DateTime, Duration, FixedOffset, NaiveDate, Utc};
use std::fmt::Arguments;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const LOG_DIRECTORY: &str = "data/logs";
const LOG_RETENTION_DAYS: i64 = 30;
const SHANGHAI_OFFSET_SECONDS: i32 = 8 * 60 * 60;

/// 全局日志订阅回调函数签名：`(时间, 级别标签, 消息正文)`。
pub type LogHook = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;

static LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();
static LOG_HOOK: OnceLock<Mutex<Option<LogHook>>> = OnceLock::new();

#[derive(Clone, Copy)]
enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

impl LogLevel {
    fn tag(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warning => "WARN",
            Self::Error => "ERROR",
        }
    }
}

enum Logger {
    Console,
    File(FileLogger),
    ConsoleAndFile(FileLogger),
}

struct FileLogger {
    directory: PathBuf,
    date: NaiveDate,
    file: File,
}

impl FileLogger {
    fn new(root: &Path) -> io::Result<Self> {
        let directory = root.join(LOG_DIRECTORY);
        let today = shanghai_now().date_naive();
        fs::create_dir_all(&directory)?;
        if let Err(error) = cleanup_old_log_files(&directory, today) {
            write_console(&format!("清理过期日志失败: {error}"));
        }
        let file = open_log_file(&directory, today)?;
        Ok(Self {
            directory,
            date: today,
            file,
        })
    }

    fn write(&mut self, level: LogLevel, message: &str) -> io::Result<()> {
        let now = shanghai_now();
        let today = now.date_naive();
        if self.date != today {
            if let Err(error) = cleanup_old_log_files(&self.directory, today) {
                write_console(&format!("清理过期日志失败: {error}"));
            }
            self.file = open_log_file(&self.directory, today)?;
            self.date = today;
        }
        let line = format!(
            "{} [{}] {message}\n",
            now.format("%Y-%m-%d %H:%M:%S%.3f"),
            level.tag()
        );
        self.file.write_all(line.as_bytes())?;
        self.file.flush()
    }
}

fn open_log_file(directory: &Path, date: NaiveDate) -> io::Result<File> {
    let path = directory.join(format!("{}.log", date.format("%Y%m%d")));

    let mut options = OpenOptions::new();
    options.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o666);
    }

    let file = options.open(&path)?;
    set_log_file_permissions(&path)?;
    Ok(file)
}

fn cleanup_old_log_files(directory: &Path, today: NaiveDate) -> io::Result<()> {
    let cutoff = today - Duration::days(LOG_RETENTION_DAYS);
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }

        let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(date) = parse_log_date(&file_name) else {
            continue;
        };
        if date < cutoff {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn parse_log_date(file_name: &str) -> Option<NaiveDate> {
    let date = file_name.strip_suffix(".log")?;
    if date.len() != 8 || !date.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y%m%d").ok()
}

#[cfg(unix)]
fn set_log_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = fs::metadata(path)?.permissions();
    if permissions.mode() & 0o777 == 0o666 {
        return Ok(());
    }
    permissions.set_mode(0o666);
    match fs::set_permissions(path, permissions) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result,
    }
}

#[cfg(windows)]
// Windows 文件创建后可能继承目录只读标记，此处仅在 Windows 平台清除只读属性。
#[allow(clippy::permissions_set_readonly_false)]
fn set_log_file_permissions(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    if permissions.readonly() {
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn set_log_file_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn shanghai_now() -> DateTime<FixedOffset> {
    let offset =
        FixedOffset::east_opt(SHANGHAI_OFFSET_SECONDS).expect("Asia/Shanghai 时区偏移量必须有效");
    Utc::now().with_timezone(&offset)
}

/// 返回 Asia/Shanghai 时区的当前格式化时间戳。
pub fn shanghai_timestamp() -> String {
    shanghai_now().format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

/// 注册或清除全局日志钩子（在日志锁外异步安全调用）。
pub fn set_hook(hook: Option<LogHook>) {
    let slot = LOG_HOOK.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = hook;
    }
}

fn write_console(message: &str) {
    std::eprintln!("{message}");
}

/// 初始化应用日志；debug 构建同时输出控制台和共享按日日志，release 构建写入共享按日日志。
pub fn init(root: &Path) {
    let logger = match FileLogger::new(root) {
        Ok(logger) if cfg!(debug_assertions) => Logger::ConsoleAndFile(logger),
        Ok(logger) => Logger::File(logger),
        Err(error) => {
            write_console(&format!("初始化文件日志失败: {error}"));
            Logger::Console
        }
    };

    let _ = LOGGER.set(Mutex::new(logger));
}

/// 写入一条错误级别日志。
pub fn error(args: Arguments<'_>) {
    log(LogLevel::Error, args);
}

/// 写入一条调试级别日志。
pub fn debug(args: Arguments<'_>) {
    log(LogLevel::Debug, args);
}

/// 写入一条信息级别日志。
pub fn info(args: Arguments<'_>) {
    log(LogLevel::Info, args);
}

/// 写入一条警告级别日志。
pub fn warning(args: Arguments<'_>) {
    log(LogLevel::Warning, args);
}

fn write_logger(level: LogLevel, message: &str) {
    let Some(logger) = LOGGER.get() else {
        write_console_message(level, message);
        return;
    };

    let Ok(mut logger) = logger.lock() else {
        write_console_message(level, message);
        return;
    };

    let result = match &mut *logger {
        Logger::Console => {
            write_console_message(level, message);
            Ok(())
        }
        Logger::File(logger) => logger.write(level, message),
        Logger::ConsoleAndFile(logger) => {
            write_console_message(level, message);
            logger.write(level, message)
        }
    };
    if let Err(error) = result {
        write_console(&format!("写入文件日志失败: {error}; {message}"));
    }
}

fn emit_hook(timestamp: &str, level: LogLevel, message: &str) {
    let hook = LOG_HOOK
        .get()
        .and_then(|slot| slot.lock().ok())
        .and_then(|guard| guard.clone());
    if let Some(hook) = hook {
        hook(timestamp, level.tag(), message);
    }
}

fn log(level: LogLevel, args: Arguments<'_>) {
    let message = args.to_string();
    let timestamp = shanghai_timestamp();
    write_logger(level, &message);
    emit_hook(&timestamp, level, &message);
}

fn write_console_message(level: LogLevel, message: &str) {
    match level {
        LogLevel::Debug => write_console(&format!("[DEBUG] {message}")),
        LogLevel::Info => write_console(&format!("[INFO] {message}")),
        LogLevel::Warning => write_console(&format!("[WARN] {message}")),
        LogLevel::Error => write_console(message),
    }
}

#[cfg(test)]
#[path = "log_test.rs"]
mod tests;
