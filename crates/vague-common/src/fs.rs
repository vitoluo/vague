// 文件系统公共原语：提供跨平台跨权限原子落盘能力。

use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// 使用同目录临时文件 + `rename` 原子写入目标文件，自动创建父目录并兼容普通权限与提权进程交替读写。
pub fn atomic_write_file(target: &Path, data: &[u8]) -> io::Result<()> {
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

    if let Err(error) = fs::write(&temp_path, data) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    sync_temp_permissions(parent, &temp_path, target);

    if let Err(error) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    Ok(())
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
        {
            let _ = chown(&dir, Some(uid), Some(gid));
        }
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_parent_dir(parent: &Path) -> io::Result<()> {
    fs::create_dir_all(parent)
}

#[cfg(unix)]
fn sync_temp_permissions(parent: &Path, temp_path: &Path, _target: &Path) {
    if let (Ok(parent_meta), Ok(temp_meta)) = (fs::metadata(parent), fs::metadata(temp_path))
        && (temp_meta.uid() != parent_meta.uid() || temp_meta.gid() != parent_meta.gid())
    {
        let _ = chown(temp_path, Some(parent_meta.uid()), Some(parent_meta.gid()));
    }
    let _ = fs::set_permissions(temp_path, fs::Permissions::from_mode(0o644));
}

#[cfg(windows)]
fn sync_temp_permissions(_parent: &Path, temp_path: &Path, target: &Path) {
    clear_windows_readonly_file(temp_path);
    clear_windows_readonly_file(target);
}

#[cfg(not(any(unix, windows)))]
fn sync_temp_permissions(_parent: &Path, _temp_path: &Path, _target: &Path) {}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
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
