use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vague-common-version-test-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建临时目录失败");
    dir
}

#[test]
fn parse_version_handles_prefix_whitespace_and_invalid_inputs() {
    assert_eq!(
        parse_version("3.0.0"),
        Some(Version {
            major: 3,
            minor: 0,
            patch: 0
        })
    );
    assert_eq!(
        parse_version("  v2.1.4\n"),
        Some(Version {
            major: 2,
            minor: 1,
            patch: 4
        })
    );
    assert_eq!(
        parse_version("V1.2.3"),
        Some(Version {
            major: 1,
            minor: 2,
            patch: 3
        })
    );
    assert_eq!(parse_version(""), None);
    assert_eq!(parse_version("1.2"), None);
    assert_eq!(parse_version("1.2.3.4"), None);
    assert_eq!(parse_version("1.2.3-beta"), None);
    assert_eq!(parse_version("1.a.3"), None);
}

#[test]
fn version_ordering_and_display_match_semver() {
    let v1 = Version {
        major: 1,
        minor: 9,
        patch: 9,
    };
    let v2 = Version {
        major: 2,
        minor: 0,
        patch: 0,
    };
    let v3 = Version {
        major: 2,
        minor: 0,
        patch: 1,
    };
    assert!(v1 < v2);
    assert!(v2 < v3);
    assert_eq!(v2.to_string(), "2.0.0");
}

#[test]
fn read_and_write_config_version_roundtrip_missing_and_invalid() {
    let root = temp_dir("roundtrip");
    assert_eq!(read_config_version(&root).expect("缺失应返回 Ok(None)"), None);

    let v3 = Version {
        major: 3,
        minor: 0,
        patch: 0,
    };
    write_config_version(&root, v3).expect("写入版本失败");
    assert_eq!(read_config_version(&root).expect("读取版本失败"), Some(v3));

    fs::write(root.join(CONFIG_VERSION_PATH), "not-a-version").expect("写入非法版本失败");
    let err = read_config_version(&root).expect_err("非法版本应报错");
    assert!(err.contains("格式无效"), "实际错误：{err}");

    let _ = fs::remove_dir_all(&root);
}
