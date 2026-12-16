use super::*;
use std::path::PathBuf;

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vague_platform_secret_{name}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建测试目录失败");
    dir
}

#[cfg(target_os = "windows")]
#[test]
fn windows_dpapi_round_trip_and_preserves_corrupted_file() {
    let dir = tmp_dir("dpapi");
    let key_file = dir.join("data").join(".master.key");
    let expected = vec![0x42_u8; 32];

    let first =
        load_or_create_key(&key_file, 32, || expected.clone()).expect("首次创建 DPAPI 主密钥失败");
    assert_eq!(first, expected);
    assert!(key_file.exists());
    assert_ne!(fs::read(&key_file).unwrap(), expected);

    let second =
        load_or_create_key(&key_file, 32, || vec![0x99_u8; 32]).expect("二次读取 DPAPI 主密钥失败");
    assert_eq!(second, expected);

    let corrupted = b"corrupted-dpapi-payload";
    fs::write(&key_file, corrupted).expect("写入损坏测试数据失败");
    assert!(load_or_create_key(&key_file, 32, || vec![0xaa_u8; 32]).is_err());
    assert_eq!(fs::read(&key_file).unwrap(), corrupted);
}

#[test]
fn load_key_returns_not_found_without_creating_file() {
    let dir = tmp_dir("readonly");
    let key_file = dir.join("data").join(".master.key");

    let err = load_key(&key_file, 32).expect_err("缺失密钥时必须报错");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(!key_file.exists(), "只读加载不能生成新密钥文件");
}

#[cfg(unix)]
#[test]
fn unix_key_file_uses_0600_and_preserves_invalid_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmp_dir("unix_key_file");
    let key_file = dir.join("data").join(".master.key");
    let expected = vec![0x5a_u8; 32];

    let first =
        load_or_create_key(&key_file, 32, || expected.clone()).expect("首次创建密钥文件失败");
    assert_eq!(first, expected);
    let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let second =
        load_or_create_key(&key_file, 32, || vec![0x11_u8; 32]).expect("二次读取密钥文件失败");
    assert_eq!(second, expected);

    let invalid = vec![0x22_u8; 8];
    fs::write(&key_file, &invalid).expect("写入长度非法测试数据失败");
    assert!(load_or_create_key(&key_file, 32, || vec![0x33_u8; 32]).is_err());
    assert_eq!(fs::read(&key_file).unwrap(), invalid);
}
