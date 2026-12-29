use super::*;
use std::fs;

use crate::consts::{CONFIGS_DIR, PROXY_CONFIG_PATH};

fn tmp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vague_cfg_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("data")).expect("创建测试目录失败");
    dir
}

fn random_test_key() -> [u8; 32] {
    use rand::RngExt;
    let mut key = [0_u8; 32];
    rand::rng().fill(&mut key);
    key
}

fn read_yaml_json(path: &Path) -> serde_json::Value {
    serde_saphyr::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn creates_default_file_when_missing() {
    let root = tmp_root("missing");
    let cfg = load(&root).unwrap();
    let path = root.join(APP_CONFIG_PATH);
    assert!(path.exists(), "缺失时应落盘默认 app.yaml");
    let serialized = read_yaml_json(&path);

    assert!(!cfg.settings.app.silent_start);
    assert!(serialized.get("proxy_status").is_some());
    assert!(serialized.get("configs").is_some());
    assert!(serialized["settings"].get("app").is_some());
    assert!(serialized["settings"].get("proxy").is_none());
    assert!(serialized["settings"].get("tun").is_none());
    assert!(serialized["settings"].get("clash").is_none());
    assert!(serialized["settings"].get("probe").is_none());
    assert!(!root.join(PROXY_CONFIG_PATH).exists());

    let before = fs::read_to_string(&path).unwrap();
    load(&root).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        before,
        "二次加载不得产生无意义重写"
    );
}

#[test]
fn persists_memory_updates_across_reload() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_root("persist");
    init_test_state(&root);

    update(|c| {
        c.proxy_status.system = true;
        c.settings.app.silent_start = true;
        c.settings.app.theme = ThemeMode::Dark;
    });

    let reloaded = load(&root).unwrap();
    assert!(reloaded.proxy_status.system);
    assert!(reloaded.settings.app.silent_start);
    assert_eq!(reloaded.settings.app.theme, ThemeMode::Dark);
}

#[test]
fn serialize_for_disk_encrypts_source_uri_without_mutating_memory() {
    let root = tmp_root("serialize_disk");
    crypto::with_test_key(random_test_key(), || {
        let mut cfg = AppConfig::default();
        cfg.configs.push(ConfigEntry {
            name: "测试".into(),
            enabled: true,
            source_type: SourceType::Http,
            source_uri: "https://example.com/sub?token=xyz".into(),
            sort: 0,
            path: "data/configs/test.yaml".into(),
        });
        let disk_yaml = serialize_for_disk(&root, &cfg).unwrap();
        assert!(!disk_yaml.contains("token=xyz"));
        assert_eq!(
            cfg.configs[0].source_uri,
            "https://example.com/sub?token=xyz"
        );
        let parsed: serde_json::Value = serde_saphyr::from_str(&disk_yaml).unwrap();
        let encrypted_uri = parsed["configs"][0]["source_uri"].as_str().unwrap();
        assert!(crypto::is_encrypted(encrypted_uri));
        assert_eq!(
            crypto::decrypt(&root, encrypted_uri).unwrap(),
            "https://example.com/sub?token=xyz"
        );
    });
}

#[test]
fn missing_master_key_blocks_load_and_writes_and_recovers_with_old_key() {
    let root = tmp_root("missing_key_repro");
    let key_file = root.join(crate::consts::MASTER_KEY_PATH);
    let configs_dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&configs_dir).unwrap();
    let cfg_path = configs_dir.join("0000000000000001.yaml");
    fs::write(&cfg_path, "proxies:\n  - name: old-node\n").unwrap();

    let initial = AppConfig {
        configs: vec![ConfigEntry {
            name: "旧配置".into(),
            enabled: true,
            source_type: SourceType::Http,
            source_uri: "https://example.com/sub?token=old-secret".into(),
            sort: 0,
            path: format!("{CONFIGS_DIR}/0000000000000001.yaml"),
        }],
        ..AppConfig::default()
    };
    write_config_file(&root, &initial, "测试初始化").unwrap();
    assert_eq!(
        load(&root).unwrap().configs[0].source_uri,
        "https://example.com/sub?token=old-secret"
    );

    let backup_key = fs::read(&key_file).unwrap();
    let app_yaml_snapshot = fs::read(root.join(APP_CONFIG_PATH)).unwrap();
    let cfg_file_snapshot = fs::read(&cfg_path).unwrap();
    fs::remove_file(&key_file).unwrap();

    assert!(load(&root).unwrap_err().contains("主密钥文件缺失"));
    assert!(!key_file.exists());
    assert_eq!(
        fs::read(root.join(APP_CONFIG_PATH)).unwrap(),
        app_yaml_snapshot
    );
    assert_eq!(fs::read(&cfg_path).unwrap(), cfg_file_snapshot);
    assert!(
        write_config_file(&root, &AppConfig::default(), "禁止覆盖")
            .unwrap_err()
            .contains("主密钥文件缺失")
    );
    assert!(
        crypto::encrypt(&root, "foo: bar\n")
            .unwrap_err()
            .contains("主密钥文件缺失")
    );
    assert!(!key_file.exists());

    fs::write(&key_file, &backup_key).unwrap();
    let mut recovered = load(&root).unwrap();
    assert_eq!(
        recovered.configs[0].source_uri,
        "https://example.com/sub?token=old-secret"
    );
    let new_cfg_path = configs_dir.join("0000000000000002.yaml");
    fs::write(
        &new_cfg_path,
        crypto::encrypt(&root, "proxies:\n  - name: new-node\n").unwrap(),
    )
    .unwrap();
    recovered.configs.push(ConfigEntry {
        name: "新配置".into(),
        enabled: false,
        source_type: SourceType::Http,
        source_uri: "https://example.com/sub?token=new-secret".into(),
        sort: 1,
        path: format!("{CONFIGS_DIR}/0000000000000002.yaml"),
    });
    write_config_file(&root, &recovered, "恢复后写入").unwrap();
    let reloaded = load(&root).unwrap();
    assert_eq!(
        reloaded.configs[1].source_uri,
        "https://example.com/sub?token=new-secret"
    );
    assert_eq!(
        crypto::decrypt(&root, &fs::read_to_string(&new_cfg_path).unwrap()).unwrap(),
        "proxies:\n  - name: new-node\n"
    );
}

#[test]
fn invalid_or_corrupt_app_yaml_returns_error_without_overwriting() {
    for (tag, content, expected_err) in [
        (
            "corrupt_yaml",
            "settings:\n  app:\n    silent_start: [bad\n",
            "解析 app.yaml 失败",
        ),
        (
            "invalid_schema",
            "proxy_status:\n  system: \"not-a-bool\"\n",
            "解析 app.yaml 失败",
        ),
    ] {
        let root = tmp_root(tag);
        let app_yaml = root.join(APP_CONFIG_PATH);
        fs::write(&app_yaml, content).unwrap();
        assert!(load(&root).unwrap_err().contains(expected_err));
        assert_eq!(fs::read_to_string(&app_yaml).unwrap(), content);
    }
}

#[test]
fn missing_master_key_blocks_load_even_when_only_config_file_is_encrypted() {
    let root = tmp_root("missing_key_file_only");
    let key_file = root.join(crate::consts::MASTER_KEY_PATH);
    let configs_dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&configs_dir).unwrap();
    fs::write(
        configs_dir.join("0000000000000009.yaml"),
        crypto::encrypt(&root, "mode: rule\n").unwrap(),
    )
    .unwrap();
    let cfg = AppConfig {
        configs: vec![ConfigEntry {
            name: "无源地址配置".into(),
            enabled: true,
            source_type: SourceType::File,
            source_uri: String::new(),
            sort: 0,
            path: format!("{CONFIGS_DIR}/0000000000000009.yaml"),
        }],
        ..AppConfig::default()
    };
    write_config_file(&root, &cfg, "初始化").unwrap();
    fs::remove_file(&key_file).unwrap();
    assert!(load(&root).unwrap_err().contains("主密钥文件缺失"));
    assert!(!key_file.exists());
}

#[test]
fn concurrent_try_update_and_persist_latest_do_not_deadlock_or_corrupt() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_root("concurrent_persist");
    init_test_state(&root);

    let handles = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                for step in 0..8_u32 {
                    if worker % 2 == 0 {
                        let _ = try_update(|cfg| cfg.settings.app.silent_start = step % 2 == 0);
                    } else {
                        assert!(try_update(|cfg| cfg.proxy_status.system = step % 2 == 1).is_ok());
                    }
                }
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        handle.join().expect("并发落盘线程不应 panic 或死锁");
    }
    let _ = load(&root).unwrap();
}

#[test]
fn unchanged_snake_case_app_yaml_keeps_exact_ciphertext_nonce() {
    let root = tmp_root("unchanged_nonce");
    fs::create_dir_all(root.join(CONFIGS_DIR)).unwrap();
    crypto::with_test_key(random_test_key(), || {
        let cfg_rel = format!("{CONFIGS_DIR}/0000000000000001.yaml");
        fs::write(
            root.join(&cfg_rel),
            crypto::encrypt(&root, "proxies: []\n").unwrap(),
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.configs.push(ConfigEntry {
            name: "我的订阅".into(),
            enabled: false,
            source_type: SourceType::Http,
            source_uri: "https://example.com/sub".into(),
            sort: 0,
            path: cfg_rel,
        });
        write_config_file(&root, &cfg, "初始").unwrap();
        let before = fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap();
        load(&root).unwrap();
        assert_eq!(
            fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap(),
            before
        );
    });
}
