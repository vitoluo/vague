// 文件系统公共原语：提供跨平台跨权限原子落盘能力。

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
const DEFAULT_UNIX_FILE_MODE: u32 = 0o644;
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// 使用同目录临时文件 + `rename` 原子写入目标文件，自动创建父目录并兼容普通权限与提权进程交替读写。
///
/// 当 `unix_mode` 为 `Some(mode)` 时，在 Unix 平台以该权限创建临时文件并在失败时向上返回权限设置错误。
pub fn atomic_write_file(target: &Path, data: &[u8], unix_mode: Option<u32>) -> io::Result<()> {
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            ensure_parent_dir(parent)?;
            parent
        }
        _ => Path::new("."),
    };

    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "目标文件路径缺少有效文件名"))?;

    let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    #[cfg(unix)]
    let mode = unix_mode.unwrap_or(DEFAULT_UNIX_FILE_MODE);
    #[cfg(not(unix))]
    let _ = unix_mode;

    let write_result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        options.mode(mode);
        let mut file = options.open(&temp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    #[cfg(unix)]
    {
        match sync_file_permissions_with_parent(parent, &temp_path, mode) {
            Ok(None) => {}
            Ok(Some(error)) => {
                crate::log::warning(format_args!(
                    "对齐文件属主失败（{}）：{error}",
                    temp_path.display()
                ));
            }
            Err(error) => {
                if unix_mode.is_some() {
                    let _ = fs::remove_file(&temp_path);
                    return Err(error);
                }
                crate::log::warning(format_args!(
                    "对齐临时文件权限失败（{}）：{error}",
                    temp_path.display()
                ));
            }
        }
    }
    #[cfg(windows)]
    clear_windows_readonly_file(target);

    if let Err(error) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    Ok(())
}

/// 在 Unix 上将目标文件属主与父目录对齐，并显式设置文件权限位。
///
/// 返回 `Ok(Some(error))` 表示权限位已对齐但非 `PermissionDenied` 的属主对齐失败，
/// 交由调用方按自身锁上下文安全记录告警，避免在持日志锁路径重入 `LOGGER`。
#[cfg(unix)]
pub(crate) fn sync_file_permissions_with_parent(
    parent: &Path,
    path: &Path,
    mode: u32,
) -> io::Result<Option<io::Error>> {
    let file_meta = fs::metadata(path)?;
    let mut chown_warn = None;
    if let Ok(parent_meta) = fs::metadata(parent)
        && (file_meta.uid() != parent_meta.uid() || file_meta.gid() != parent_meta.gid())
        && let Err(error) = chown(path, Some(parent_meta.uid()), Some(parent_meta.gid()))
        && error.kind() != io::ErrorKind::PermissionDenied
    {
        chown_warn = Some(error);
    }
    let current = file_meta.permissions().mode() & 0o777;
    if current != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(chown_warn)
}

#[cfg(unix)]
fn ensure_parent_dir(parent: &Path) -> io::Result<()> {
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = parent;
    let ancestor = loop {
        if cur.as_os_str().is_empty() {
            break Path::new(".");
        }
        if fs::symlink_metadata(cur).is_ok() {
            break cur;
        }
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(next) if !next.as_os_str().is_empty() => cur = next,
            _ => break Path::new("."),
        }
    };

    let ancestor_ids = fs::metadata(ancestor).ok().map(|m| (m.uid(), m.gid()));
    fs::create_dir_all(parent)?;

    for dir in missing.into_iter().rev() {
        if let Some((uid, gid)) = ancestor_ids
            && let Ok(meta) = fs::metadata(&dir)
            && (meta.uid() != uid || meta.gid() != gid)
            && let Err(error) = chown(&dir, Some(uid), Some(gid))
            && error.kind() != io::ErrorKind::PermissionDenied
        {
            crate::log::warning(format_args!(
                "对齐新建目录属主失败（{}）：{error}",
                dir.display()
            ));
        }
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_parent_dir(parent: &Path) -> io::Result<()> {
    fs::create_dir_all(parent)
}

#[cfg(windows)]
#[allow(
    clippy::permissions_set_readonly_false,
    reason = "Windows 目标文件可能带只读标记，原子替换前需清除"
)]
fn clear_windows_readonly_file(path: &Path) {
    if let Ok(meta) = fs::metadata(path)
        && meta.is_file()
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(test)]
#[path = "fs_test.rs"]
mod tests;
