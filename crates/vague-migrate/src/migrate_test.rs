use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use vague_common::version::{Version, read_config_version, write_config_version};

use crate::{
    APP_CONFIG_PATH, CONFIGS_DIR, LEGACY_PROBE_YAML_PATH, MASTER_KEY_PATH, PROBE_CONFIG_PATH,
    PROBE_YAML_PATH, PROXY_CONFIG_PATH, SKIP_PROBE_AUTO_PATH, V2_0_0, V3_0_0, args, crypto,
    run_migration,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vague-migrate-test-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("创建临时目录失败");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("创建父目录失败");
    }
    fs::write(&path, content).expect("写入测试文件失败");
}

#[test]
fn args_parser_accepts_only_single_non_empty_data_dir() {
    let parsed = args::parse_from([OsString::from("--data-dir"), OsString::from("/tmp/vague")])
        .expect("合法参数应通过");
    assert_eq!(parsed.data_dir, PathBuf::from("/tmp/vague"));

    assert!(args::parse_from([]).is_err());
    assert!(args::parse_from([OsString::from("--data-dir")]).is_err());
    assert!(args::parse_from([OsString::from("--data-dir"), OsString::from("")]).is_err());
    assert!(args::parse_from([OsString::from("--unknown"), OsString::from("x")]).is_err());
    assert!(
        args::parse_from([
            OsString::from("--data-dir"),
            OsString::from("a"),
            OsString::from("--data-dir"),
            OsString::from("b"),
        ])
        .is_err()
    );
}

#[test]
fn empty_dir_with_empty_configs_writes_v3_without_creating_master_key() {
    let root = temp_dir("empty");
    fs::create_dir_all(root.join(CONFIGS_DIR)).expect("创建空 configs 目录失败");
    fs::create_dir_all(root.join("data/runtime")).expect("创建空 runtime 目录失败");

    run_migration(&root, V3_0_0).expect("空目录迁移应成功");
    assert_eq!(read_config_version(&root).unwrap(), Some(V3_0_0));
    assert!(!root.join(MASTER_KEY_PATH).exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v1_full_migration_upgrades_to_v3_and_is_idempotent() {
    let root = temp_dir("v1-full");
    write_file(&root, "data/configs/main.yaml", "proxies: []\n");
    write_file(&root, "data/overrides/sub.yaml", "rules: []\n");
    write_file(&root, LEGACY_PROBE_YAML_PATH, "payload:\n  - DOMAIN,example.com\n");
    write_file(
        &root,
        APP_CONFIG_PATH,
        r#"proxy-status:
  system: true
  tun: false
overrides:
  - name: sub.yaml
    enabled: true
    source-type: http
    source-uri: https://example.com/sub.yaml?token=secret
    sort: 0
    path: data/overrides/sub.yaml
configs:
  - name: main.yaml
    enabled: false
    source-type: file
    source-uri: main.yaml
    sort: 0
    path: data/configs/main.yaml
settings:
  clash:
    mixed-port: 7899
    allow-lan: true
    bind-address: 127.0.0.1
    tun:
      enable: true
      route-exclude-address:
        - 10.0.0.0/8
      stack: gvisor
  probe:
    enabled: true
    probe_proxy: ProbeProxy
    connect_timeout_seconds: 4
    low_speed:
      enabled: true
      window_seconds: 5
      direct_kb_per_second: 80
      proxy_speed_ratio: 2.5
"#,
    );

    run_migration(&root, V3_0_0).expect("v1 全量迁移应成功");
    assert_eq!(read_config_version(&root).unwrap(), Some(V3_0_0));
    assert!(root.join(MASTER_KEY_PATH).exists());
    assert!(!root.join("data/configs/main.yaml").exists());
    assert!(!root.join("data/overrides/sub.yaml").exists());
    assert!(!root.join(LEGACY_PROBE_YAML_PATH).exists());
    assert!(root.join(PROBE_YAML_PATH).exists());
    assert!(root.join(PROBE_CONFIG_PATH).exists());
    assert!(root.join(PROXY_CONFIG_PATH).exists());

    let app_text = fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap();
    let app: Value = serde_saphyr::from_str(&app_text).unwrap();
    assert!(app.get("overrides").is_none());
    assert!(app.get("proxy_status").is_some());
    assert!(app.get("settings").and_then(|s| s.get("clash")).is_none());
    assert!(app.get("settings").and_then(|s| s.get("proxy")).is_none());
    assert!(app.get("settings").and_then(|s| s.get("tun")).is_none());
    assert!(app.get("settings").and_then(|s| s.get("probe")).is_none());

    let configs = app["configs"].as_array().unwrap();
    assert_eq!(configs.len(), 2);
    let mut nonces = Vec::new();
    for entry in configs {
        let uri = entry["source_uri"].as_str().unwrap();
        assert!(crypto::is_encrypted(uri));
        nonces.push(uri.to_string());
        let rel = entry["path"].as_str().unwrap();
        let file_name = Path::new(rel).file_name().unwrap().to_str().unwrap();
        assert_eq!(file_name.len(), 21);
        let content = fs::read_to_string(root.join(rel)).unwrap();
        assert!(crypto::is_encrypted(&content));
        if entry["source_type"].as_str() == Some("http") {
            let name = entry["name"].as_str().unwrap();
            assert_eq!(name, file_name);
        }
    }

    let probe_text = fs::read_to_string(root.join(PROBE_CONFIG_PATH)).unwrap();
    let probe: Value = serde_saphyr::from_str(&probe_text).unwrap();
    assert_eq!(probe["low_speed"]["min_proxy_kb_per_second"].as_u64(), Some(80));

    let proxy_text = fs::read_to_string(root.join(PROXY_CONFIG_PATH)).unwrap();
    let proxy: Value = serde_saphyr::from_str(&proxy_text).unwrap();
    assert_eq!(proxy["proxy"]["port"].as_u64(), Some(7899));
    assert_eq!(proxy["proxy"]["allow_lan"].as_bool(), Some(true));
    assert!(proxy.get("dns").is_some());

    // 幂等重跑不修改密文 nonce
    run_migration(&root, V3_0_0).expect("重跑应幂等成功");
    let app_after: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();
    let nonces_after: Vec<String> = app_after["configs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["source_uri"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(nonces, nonces_after);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v1_without_app_yaml_encrypts_configs_dir_only() {
    let root = temp_dir("v1-no-app");
    write_file(&root, "data/configs/raw.yaml", "proxies: []\n");

    run_migration(&root, V3_0_0).expect("无 app.yaml 迁移应成功");
    assert_eq!(read_config_version(&root).unwrap(), Some(V3_0_0));
    let content = fs::read_to_string(root.join("data/configs/raw.yaml")).unwrap();
    assert!(crypto::is_encrypted(&content));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_migration_extracts_proxy_backfills_probe_and_converts_skip_auto() {
    let root = temp_dir("v2-full");
    let encrypted_uri = crypto::encrypt(&root, "https://example.com/sub").unwrap();
    let encrypted_cfg = crypto::encrypt(&root, "proxies: []\n").unwrap();
    write_file(&root, "data/configs/1234567890123456.yaml", &encrypted_cfg);
    write_file(
        &root,
        APP_CONFIG_PATH,
        &format!(
            r#"proxy_status:
  system: false
  tun: false
configs:
  - name: 1234567890123456.yaml
    enabled: true
    source_type: http
    source_uri: "{encrypted_uri}"
    sort: 0
    path: data/configs/1234567890123456.yaml
settings:
  clash:
    legacy: true
  proxy:
    port: 7891
    allow_lan: false
  tun:
    enable: true
    device: ""
"#
        ),
    );
    write_file(&root, LEGACY_PROBE_YAML_PATH, "payload:\n  - DOMAIN,old.com\n");
    write_file(&root, PROBE_YAML_PATH, "payload:\n  - DOMAIN,new.com\n");
    write_file(
        &root,
        PROBE_CONFIG_PATH,
        r#"enabled: false
low_speed:
  enabled: true
  window_seconds: 5
  direct_kb_per_second: 120
  proxy_speed_ratio: 3.0
"#,
    );
    write_file(
        &root,
        SKIP_PROBE_AUTO_PATH,
        "targets:\n  - legacy.example.com\n  - target: dated.example.com\n    skipped_at: 100\n",
    );

    run_migration(&root, V3_0_0).expect("v2 迁移应成功");
    assert_eq!(read_config_version(&root).unwrap(), Some(V3_0_0));

    // probe.yaml 并存时保留目标
    let probe_rules = fs::read_to_string(root.join(PROBE_YAML_PATH)).unwrap();
    assert!(probe_rules.contains("new.com"));
    assert!(root.join(LEGACY_PROBE_YAML_PATH).exists());

    // min_proxy_kb_per_second 按 max(50, direct) 回填
    let probe: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(PROBE_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(probe["low_speed"]["min_proxy_kb_per_second"].as_u64(), Some(120));

    // skip-probe-auto.yaml 纯字符串转换
    let skip: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(SKIP_PROBE_AUTO_PATH)).unwrap())
            .unwrap();
    let targets = skip["targets"].as_array().unwrap();
    assert_eq!(targets[0]["target"].as_str(), Some("legacy.example.com"));
    assert!(targets[0]["skipped_at"].as_u64().is_some());
    assert_eq!(targets[1]["target"].as_str(), Some("dated.example.com"));
    assert_eq!(targets[1]["skipped_at"].as_u64(), Some(100));

    // 既有密文 nonce 未变
    let app: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(app["configs"][0]["source_uri"].as_str(), Some(encrypted_uri.as_str()));
    assert!(app["settings"].get("clash").is_none());
    assert!(root.join(PROXY_CONFIG_PATH).exists());
    let proxy: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(PROXY_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(proxy["tun"]["device"].as_str(), Some("vague"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn higher_disk_version_is_rejected_without_modification() {
    let root = temp_dir("too-new");
    let v9 = Version {
        major: 9,
        minor: 9,
        patch: 9,
    };
    write_config_version(&root, v9).unwrap();

    let err = run_migration(&root, V3_0_0).expect_err("高版本应拒绝迁移");
    assert!(err.contains("高于"), "实际错误：{err}");
    assert_eq!(read_config_version(&root).unwrap(), Some(v9));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ciphertext_in_overrides_without_master_key_blocks_without_creating_key() {
    let root = temp_dir("missing-key-overrides");
    write_file(
        &root,
        APP_CONFIG_PATH,
        r#"overrides:
  - name: secret
    source-uri: "enc:v1:AAAA"
    path: data/overrides/secret.yaml
"#,
    );

    let err = run_migration(&root, V3_0_0).expect_err("缺密钥且含密文应阻断");
    assert!(err.contains("主密钥文件缺失"), "实际错误：{err}");
    assert!(!root.join(MASTER_KEY_PATH).exists());
    assert_eq!(read_config_version(&root).unwrap(), None);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn corrupted_app_yaml_fails_without_overwriting() {
    let root = temp_dir("corrupt-app");
    let broken = "settings: [unclosed";
    write_file(&root, APP_CONFIG_PATH, broken);

    let err = run_migration(&root, V3_0_0).expect_err("损坏 app.yaml 应失败");
    assert!(err.contains("解析 app.yaml 失败"), "实际错误：{err}");
    assert_eq!(fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap(), broken);
    assert_eq!(read_config_version(&root).unwrap(), None);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v1_resume_after_partial_config_encryption_completes_cleanly() {
    let err_root = temp_dir("resume-real-fail");
    // 字典序保证 01_plain.yaml 先原地加密（触发 checkpoint 1.0.0 与创建 .master.key），
    // 随后 02_bad_utf8.yaml 读取失败真实中断 v1_to_v2::migrate。
    write_file(&err_root, "data/configs/01_plain.yaml", "proxies: [b]\n");
    fs::write(err_root.join("data/configs/02_bad_utf8.yaml"), [0xFF, 0xFE]).unwrap();
    write_file(&err_root, "data/overrides/ov.yaml", "rules: []\n");
    write_file(
        &err_root,
        APP_CONFIG_PATH,
        r#"overrides:
  - name: ov.yaml
    enabled: true
    source-type: http
    source-uri: https://example.com/ov.yaml
    sort: 0
    path: data/overrides/ov.yaml
configs: []
settings:
  probe:
    enabled: true
    probe_proxy: ProbeProxy
"#,
    );

    let err = run_migration(&err_root, V3_0_0).expect_err("非法 UTF-8 配置文件应真实中断迁移");
    assert!(err.contains("读取配置文件失败"), "实际错误：{err}");
    assert!(
        err_root.join(MASTER_KEY_PATH).exists(),
        "原地加密已落盘时禁止回滚删除新建 .master.key"
    );
    assert_eq!(
        read_config_version(&err_root).unwrap(),
        Some(Version {
            major: 1,
            minor: 0,
            patch: 0
        })
    );
    let encrypted_plain =
        fs::read_to_string(err_root.join("data/configs/01_plain.yaml")).unwrap();
    assert!(crypto::is_encrypted(&encrypted_plain));
    assert_eq!(
        crypto::decrypt(&err_root, &encrypted_plain).unwrap(),
        "proxies: [b]\n",
        "保留的 .master.key 必须能正常解密已加密文件"
    );

    // 移除损坏文件后重跑，验证确实从 1.0.0 续迁并完成 v1_to_v2 与 v2_to_v3。
    fs::remove_file(err_root.join("data/configs/02_bad_utf8.yaml")).unwrap();
    run_migration(&err_root, V3_0_0).expect("从 v1 checkpoint 续迁应成功");
    assert_eq!(read_config_version(&err_root).unwrap(), Some(V3_0_0));
    assert_eq!(
        fs::read_to_string(err_root.join("data/configs/01_plain.yaml")).unwrap(),
        encrypted_plain,
        "重跑必须跳过已加密文件并保留原 nonce"
    );
    assert!(!err_root.join("data/overrides/ov.yaml").exists());
    assert!(err_root.join(PROBE_CONFIG_PATH).exists());
    let app: Value =
        serde_saphyr::from_str(&fs::read_to_string(err_root.join(APP_CONFIG_PATH)).unwrap())
            .unwrap();
    assert!(app.get("overrides").is_none());
    assert_eq!(app["configs"].as_array().unwrap().len(), 1);

    // 从 v2.0.0 断点续迁仅执行 v2->v3
    write_config_version(&err_root, V2_0_0).unwrap();
    write_file(&err_root, LEGACY_PROBE_YAML_PATH, "payload:\n  - DOMAIN,resume.com\n");
    run_migration(&err_root, V3_0_0).expect("v2 断点续迁应成功");
    assert_eq!(read_config_version(&err_root).unwrap(), Some(V3_0_0));
    assert!(err_root.join(PROBE_YAML_PATH).exists());

    let _ = fs::remove_dir_all(&err_root);
}

#[test]
fn v2_backfills_min_proxy_floor_50_and_rolls_back_side_effects_on_failure() {
    let root = temp_dir("v2-floor-50");
    write_config_version(&root, V2_0_0).unwrap();
    write_file(
        &root,
        PROBE_CONFIG_PATH,
        r#"enabled: false
low_speed:
  enabled: true
  window_seconds: 5
  direct_kb_per_second: 30
  proxy_speed_ratio: 3.0
"#,
    );
    run_migration(&root, V3_0_0).expect("direct<50 回填应成功");
    let probe: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(PROBE_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(probe["low_speed"]["min_proxy_kb_per_second"].as_u64(), Some(50));
    let _ = fs::remove_dir_all(&root);

    let fail_root = temp_dir("v2-rollback");
    write_config_version(&fail_root, V2_0_0).unwrap();
    write_file(
        &fail_root,
        APP_CONFIG_PATH,
        r#"settings:
  proxy:
    port: 7895
"#,
    );
    write_file(&fail_root, LEGACY_PROBE_YAML_PATH, "payload:\n  - DOMAIN,old.com\n");
    write_file(&fail_root, PROBE_CONFIG_PATH, "low_speed: [broken");

    let err = run_migration(&fail_root, V3_0_0).expect_err("损坏 probe-config.yaml 应阻断 v2 迁移");
    assert!(err.contains("解析 probe-config.yaml 失败"), "实际错误：{err}");
    assert_eq!(read_config_version(&fail_root).unwrap(), Some(V2_0_0));
    assert!(!fail_root.join(PROXY_CONFIG_PATH).exists(), "新建 proxy-config.yaml 应回滚删除");
    assert!(
        fail_root.join(LEGACY_PROBE_YAML_PATH).exists(),
        "已迁移的旧 probe.yaml 应回滚还原"
    );
    assert!(!fail_root.join(PROBE_YAML_PATH).exists());

    let _ = fs::remove_dir_all(&fail_root);
}

#[test]
fn v1_normalizes_backslash_config_paths_in_app_yaml() {
    let root = temp_dir("backslash-path");
    write_file(&root, "data/configs/win_name.yaml", "proxies: []\n");
    write_file(
        &root,
        APP_CONFIG_PATH,
        r#"configs:
  - name: win_name.yaml
    enabled: true
    source_type: file
    source_uri: win_name.yaml
    sort: 0
    path: 'data\configs\win_name.yaml'
"#,
    );

    run_migration(&root, V3_0_0).expect("Windows 反斜杠路径迁移应成功");
    let app: Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();
    let migrated_path = app["configs"][0]["path"].as_str().unwrap();
    assert!(migrated_path.starts_with("data/configs/"));
    assert!(!migrated_path.contains('\\'));
    assert!(!root.join("data/configs/win_name.yaml").exists());
    assert!(crypto::is_encrypted(&fs::read_to_string(root.join(migrated_path)).unwrap()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v1_rollback_removes_created_files_when_later_entry_fails() {
    let root = temp_dir("rollback");
    write_file(&root, "data/configs/first.yaml", "proxies: [first]\n");
    write_file(
        &root,
        APP_CONFIG_PATH,
        r#"configs:
  - name: first.yaml
    enabled: true
    source_type: file
    source_uri: first.yaml
    sort: 0
    path: data/configs/first.yaml
  - name: missing.yaml
    enabled: false
    source_type: file
    source_uri: missing.yaml
    sort: 1
    path: data/overrides/missing.yaml
"#,
    );

    let err = run_migration(&root, V3_0_0).expect_err("缺失旧覆写文件应报错");
    assert!(err.contains("旧覆写文件不存在"), "实际错误：{err}");
    assert_eq!(read_config_version(&root).unwrap(), None);
    assert!(
        !root.join(MASTER_KEY_PATH).exists(),
        "未执行原地加密时失败回滚应一并删除新建的主密钥"
    );
    let remaining: Vec<String> = fs::read_dir(root.join(CONFIGS_DIR))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(remaining, vec!["first.yaml".to_string()]);

    let _ = fs::remove_dir_all(&root);
}
