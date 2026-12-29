use super::*;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_common_fs_{name}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建测试目录失败");
    dir
}

#[test]
fn creates_parent_directories_and_writes_new_file() {
    let dir = temp_dir("create_new");
    let target = dir.join("nested").join("deep").join("config.yaml");

    atomic_write_file(&target, b"hello: world\n", None).expect("原子写入新文件失败");

    assert_eq!(fs::read(&target).unwrap(), b"hello: world\n");
    let entries = fs::read_dir(target.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect::<Vec<_>>();
    assert_eq!(entries, vec!["config.yaml"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn creates_relative_parent_directories_and_writes_file() {
    let base = temp_dir("rel_parent");
    let rel_target = PathBuf::from("rel_nested").join("child").join("probe.yaml");
    let prev_cwd = std::env::current_dir().expect("读取当前目录失败");
    std::env::set_current_dir(&base).expect("切换测试目录失败");

    let write_res = atomic_write_file(&rel_target, b"payload:\n  - DOMAIN,a.com\n", None);
    std::env::set_current_dir(&prev_cwd).expect("恢复工作目录失败");

    write_res.expect("相对路径新建父目录原子写入失败");
    assert_eq!(
        fs::read(base.join(&rel_target)).unwrap(),
        b"payload:\n  - DOMAIN,a.com\n"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn atomically_replaces_existing_file_without_leaving_temp_files() {
    let dir = temp_dir("replace_existing");
    let target = dir.join("app.yaml");

    atomic_write_file(&target, b"first", None).expect("首次原子写入失败");
    atomic_write_file(&target, b"second-content", None).expect("覆盖原子写入失败");

    assert_eq!(fs::read(&target).unwrap(), b"second-content");
    let entries = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect::<Vec<_>>();
    assert_eq!(entries, vec!["app.yaml"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cleans_up_temp_file_when_rename_target_is_directory() {
    let dir = temp_dir("rename_err");
    let target_dir = dir.join("occupied");
    fs::create_dir_all(&target_dir).expect("创建占位目录失败");

    let err = atomic_write_file(&target_dir, b"payload", None).expect_err("目标为目录时必须返回错误");
    assert_ne!(err.kind(), io::ErrorKind::NotFound);

    let entries = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect::<Vec<_>>();
    assert_eq!(entries, vec!["occupied"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_path_without_file_name() {
    let err = atomic_write_file(Path::new(""), b"data", None).expect_err("空路径必须返回错误");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[cfg(windows)]
#[test]
fn overwrites_readonly_target_and_clears_readonly_flag() {
    let dir = temp_dir("win_readonly");
    let target = dir.join("probe.yaml");
    atomic_write_file(&target, b"old", None).expect("初始写入失败");

    let mut perms = fs::metadata(&target).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&target, perms).expect("设置只读属性失败");

    atomic_write_file(&target, b"new", None).expect("覆盖只读文件必须成功");
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert!(!fs::metadata(&target).unwrap().permissions().readonly());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn writes_0644_mode_and_matches_parent_owner() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = temp_dir("unix_perms");
    let target = dir.join("nested").join("probe.yaml");
    atomic_write_file(&target, b"payload: []\n", None).expect("Unix 原子写入失败");

    let parent_meta = fs::metadata(target.parent().unwrap()).unwrap();
    let file_meta = fs::metadata(&target).unwrap();
    assert_eq!(file_meta.permissions().mode() & 0o777, 0o644);
    assert_eq!(file_meta.uid(), parent_meta.uid());
    assert_eq!(file_meta.gid(), parent_meta.gid());

    let _ = fs::remove_dir_all(&dir);
}
