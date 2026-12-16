use super::*;
use std::fs;

/// 创建独立临时根目录，避免污染真实运行时与并行测试互相干扰。
fn tmp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vague_cfg_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("data")).expect("创建测试目录失败");
    dir
}

#[test]
fn creates_default_file_when_missing() {
    let root = tmp_root("missing");
    let cfg = load(&root).unwrap();
    let path = root.join(APP_CONFIG_PATH);
    assert!(path.exists(), "缺失时应落盘默认 app.yaml");
    let serialized: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

    // 默认值符合 docs.md 要求。
    assert_eq!(cfg.settings.clash.log_level, LogLevel::Silent);
    assert!(cfg.settings.clash.ipv6);
    assert!(!cfg.settings.proxy.allow_lan);
    assert_eq!(cfg.settings.proxy.bind_address, "127.0.0.1");
    assert_eq!(cfg.settings.proxy.port, 7890);
    assert_eq!(cfg.settings.tun.device, "vague");
    assert_eq!(cfg.settings.tun.mtu, 9000);
    assert_eq!(
        cfg.settings.tun.exclude_address,
        DEFAULT_TUN_EXCLUDE_ADDRESS
            .iter()
            .map(|value| (*value).to_string())
            .collect::<Vec<_>>()
    );
    assert!(
        serialized["settings"]["tun"]
            .get("exclude_address")
            .is_some()
    );
    assert!(serialized.get("proxy_status").is_some());
    assert!(serialized["settings"]["proxy"].get("allow_lan").is_some());
    assert!(
        serialized["settings"]["proxy"]
            .get("bind_address")
            .is_some()
    );
    assert!(serialized["settings"]["proxy"].get("bypass_list").is_some());
    assert!(
        serialized["settings"]["proxy"]
            .get("block_quic_proxy")
            .is_some()
    );
    assert!(serialized["settings"]["clash"].get("log_level").is_some());
    assert!(serialized["settings"].get("probe").is_none());
    assert!(
        serialized["settings"]["tun"]
            .get("exclude-address")
            .is_none()
    );
    assert!(
        serialized["settings"]["tun"]
            .get("exclude-process")
            .is_none()
    );
    assert!(serialized["settings"]["clash"].get("tun").is_none());
    assert_eq!(
        cfg.settings.proxy.bypass_list,
        DEFAULT_PROXY_BYPASS_LIST
            .iter()
            .map(|value| (*value).to_string())
            .collect::<Vec<_>>()
    );
    assert!(!cfg.settings.app.silent_start);
}

#[test]
fn ignores_legacy_tun_exclude_process_and_drops_it_on_serialize() {
    let root = tmp_root("legacy_tun_exclude_process");
    let legacy = r#"settings:
  tun:
    device: vague
    mtu: 9000
    exclude-address: ["10.0.0.0/8"]
    exclude-process: ["browser.exe"]
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    let cfg = load(&root).unwrap();
    assert_eq!(cfg.settings.tun.exclude_address, ["10.0.0.0/8"]);

    let serialized: serde_json::Value =
        serde_saphyr::from_str(&serde_saphyr::to_string(&cfg).unwrap()).unwrap();
    assert!(
        serialized["settings"]["tun"]
            .get("exclude-process")
            .is_none()
    );
}

// init_test_state 复用 config::init_test_state（位于 config.rs）。

#[test]
fn persists_memory_updates_across_reload() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_root("persist");
    init_test_state(&root);

    update(|c| {
        c.proxy_status.system = true;
        c.settings.proxy.allow_lan = true;
        c.settings.tun.mtu = 1400;
        c.settings.app.silent_start = true;
    });

    // 重新加载，验证落盘生效。
    let reloaded = load(&root).unwrap();
    assert!(reloaded.proxy_status.system);
    assert!(reloaded.settings.proxy.allow_lan);
    assert_eq!(reloaded.settings.tun.mtu, 1400);
    assert!(reloaded.settings.app.silent_start);
}

#[test]
fn loads_existing_file_with_defaults_for_missing_fields() {
    let root = tmp_root("partial");
    let partial = r#"proxy-status:
  system: true
settings:
  proxy:
    uwp: []
  clash:
    log-level: debug
"#;
    fs::write(root.join(APP_CONFIG_PATH), partial).unwrap();

    let cfg = load(&root).unwrap();
    assert!(cfg.proxy_status.system);
    assert_eq!(cfg.settings.clash.log_level, LogLevel::Debug);
    // 缺失字段取默认值。
    assert!(cfg.settings.clash.ipv6);
    assert_eq!(cfg.settings.proxy.bind_address, "127.0.0.1");
    assert_eq!(cfg.settings.proxy.port, 7890);
    assert_eq!(cfg.settings.proxy.bypass_list, default_proxy_bypass_list());
    let serialized = serde_saphyr::to_string(&cfg).unwrap();
    assert!(!serialized.contains("uwp"));
    assert_eq!(cfg.settings.tun.exclude_address, default_exclude_address());
    assert!(!cfg.settings.app.silent_start);
}

#[test]
fn migrates_legacy_proxy_fields_and_rewrites_app_yaml() {
    let root = tmp_root("legacy_proxy_ingress");
    let legacy = r#"settings:
  proxy:
    bypass-list: ["example.com"]
  clash:
    allow-lan: true
    bind-address: "*"
    mixed-port: 7411
    port: 7412
    socks-port: 7413
    log-level: debug
    tun:
      mtu: 1400
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    let cfg = load(&root).unwrap();

    assert!(cfg.settings.proxy.allow_lan);
    assert_eq!(cfg.settings.proxy.bind_address, "*");
    assert_eq!(cfg.settings.proxy.port, 7411);
    assert_eq!(cfg.settings.proxy.bypass_list, ["example.com"]);
    assert_eq!(cfg.settings.clash.log_level, LogLevel::Debug);
    assert_eq!(cfg.settings.tun.mtu, 1400);

    let rewritten: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(rewritten["settings"]["proxy"]["port"], 7411);
    for key in [
        "allow-lan",
        "bind-address",
        "mixed-port",
        "port",
        "socks-port",
    ] {
        assert!(rewritten["settings"]["clash"].get(key).is_none());
    }
    assert_eq!(rewritten["settings"]["tun"]["mtu"], 1400);
    assert!(rewritten["settings"]["clash"].get("tun").is_none());
}

#[test]
fn explicit_proxy_fields_override_legacy_values() {
    let root = tmp_root("proxy_ingress_precedence");
    let legacy = r#"settings:
  proxy:
    allow-lan: false
    bind-address: "::1"
    port: 7520
  clash:
    allow-lan: true
    bind-address: "0.0.0.0"
    mixed-port: 7530
    port: 7540
    socks-port: 7550
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    let cfg = load(&root).unwrap();

    assert!(!cfg.settings.proxy.allow_lan);
    assert_eq!(cfg.settings.proxy.bind_address, "::1");
    assert_eq!(cfg.settings.proxy.port, 7520);
}

#[test]
fn legacy_port_migration_uses_priority_and_default() {
    fn migrated_port(mixed: u64, http: u64, socks: u64) -> u16 {
        let mut raw = serde_json::json!({
            "settings": {
                "clash": {
                    "mixed-port": mixed,
                    "port": http,
                    "socks-port": socks
                }
            }
        });
        config_migration::migrate_proxy_ingress(&mut raw);
        serde_json::from_value::<AppConfig>(raw)
            .unwrap()
            .settings
            .proxy
            .port
    }

    assert_eq!(migrated_port(7611, 7612, 7613), 7611);
    assert_eq!(migrated_port(0, 76_000, 7613), 7613);
    assert_eq!(migrated_port(0, 76_000, 0), 7890);
}

#[test]
fn preserves_explicit_empty_network_lists() {
    let root = tmp_root("empty_lists");
    let partial = r#"settings:
  proxy:
    bypass-list: []
  clash:
    tun:
      route-exclude-address: []
"#;
    fs::write(root.join(APP_CONFIG_PATH), partial).unwrap();

    let cfg = load(&root).unwrap();
    assert!(cfg.settings.proxy.bypass_list.is_empty());
    assert!(cfg.settings.tun.exclude_address.is_empty());
}

#[test]
fn new_tun_section_takes_precedence_even_when_empty() {
    let root = tmp_root("new_tun_precedence");
    let partial = r#"settings:
  tun: {}
  clash:
    tun:
      device: legacy-device
      mtu: 1400
      route-exclude-address: ["192.0.2.0/24"]
"#;
    fs::write(root.join(APP_CONFIG_PATH), partial).unwrap();

    let cfg = load(&root).unwrap();

    assert_eq!(cfg.settings.tun.device, "vague");
    assert_eq!(cfg.settings.tun.mtu, 9000);
    assert_eq!(cfg.settings.tun.exclude_address, default_exclude_address());
    assert!(cfg.settings.clash.ipv6);
}

#[test]
fn migrates_legacy_tun_and_prefers_new_address_key() {
    let root = tmp_root("legacy_tun_migration");
    let legacy = r#"settings:
  clash:
    tun:
      device: legacy-device
      mtu: 1400
      route-exclude-address: ["192.0.2.0/24"]
      exclude-address: ["198.51.100.0/24"]
      stack: gvisor
      strict-route: true
      auto-detect-interface: true
      exclude-interface: [eth0]
      auto-route: true
      outbound-interface: eth0
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    let cfg = load(&root).unwrap();
    let rewritten: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();

    assert_eq!(cfg.settings.tun.device, "legacy-device");
    assert_eq!(cfg.settings.tun.mtu, 1400);
    assert_eq!(cfg.settings.tun.exclude_address, ["198.51.100.0/24"]);
    assert!(rewritten["settings"]["clash"].get("tun").is_none());
    for field in [
        "stack",
        "strict-route",
        "auto-detect-interface",
        "exclude-interface",
        "auto-route",
        "outbound-interface",
    ] {
        assert!(rewritten["settings"]["tun"].get(field).is_none());
    }
    assert!(
        rewritten["settings"]["tun"]
            .get("route-exclude-address")
            .is_none()
    );
}

fn random_test_key() -> [u8; 32] {
    use rand::RngExt;
    let mut key = [0_u8; 32];
    rand::rng().fill(&mut key);
    key
}

#[test]
fn migrates_legacy_overrides_and_encrypts_configs_and_source_uris_idempotently() {
    let root = tmp_root("legacy_overrides_encrypt");
    let configs_dir = root.join(CONFIGS_DIR);
    let overrides_dir = root.join("data/overrides");
    fs::create_dir_all(&configs_dir).unwrap();
    fs::create_dir_all(&overrides_dir).unwrap();

    // 同名文件同时存在于 data/configs 与 data/overrides，验证迁移时自动避让命名冲突。
    fs::write(configs_dir.join("shared.yaml"), "from: config\n").unwrap();
    fs::write(overrides_dir.join("shared.yaml"), "from: override-high\n").unwrap();
    fs::write(overrides_dir.join("second.yaml"), "from: override-low\n").unwrap();
    fs::write(overrides_dir.join("disabled.yaml"), "from: disabled\n").unwrap();

    let legacy = r#"configs:
  - name: 基础配置
    enabled: true
    source-type: http
    source-uri: https://example.com/base.yaml?token=secret123
    path: data/configs/shared.yaml
overrides:
  - name: 低优先级覆写
    enabled: true
    source-type: file
    source-uri: C:\tmp\second.yaml
    sort: 5
    path: data/overrides/second.yaml
  - name: 禁用覆写
    enabled: false
    source-type: file
    source-uri: C:\tmp\disabled.yaml
    sort: 0
    path: data/overrides/disabled.yaml
  - name: 高优先级覆写
    enabled: true
    source-type: http
    source-uri: https://example.com/override.yaml?key=top
    sort: 1
    path: data/overrides/shared.yaml
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    crypto::with_test_key(random_test_key(), || {
        let cfg = load(&root).unwrap();

        // 内存中 source_uri 保持明文。
        assert_eq!(cfg.configs.len(), 4);
        assert_eq!(cfg.configs[0].name, "高优先级覆写");
        assert_eq!(cfg.configs[0].sort, 0);
        assert!(cfg.configs[0].enabled);
        assert_eq!(
            cfg.configs[0].source_uri,
            "https://example.com/override.yaml?key=top"
        );
        assert_eq!(cfg.configs[1].name, "低优先级覆写");
        assert_eq!(cfg.configs[1].sort, 1);
        assert!(cfg.configs[1].enabled);
        assert_eq!(cfg.configs[1].source_uri, r"C:\tmp\second.yaml");
        assert_eq!(cfg.configs[2].name, "基础配置");
        assert_eq!(cfg.configs[2].sort, 2);
        assert!(cfg.configs[2].enabled);
        assert_eq!(
            cfg.configs[2].source_uri,
            "https://example.com/base.yaml?token=secret123"
        );
        assert_eq!(cfg.configs[3].name, "禁用覆写");
        assert_eq!(cfg.configs[3].sort, 3);
        assert!(!cfg.configs[3].enabled);

        // 磁盘上 app.yaml 已移除 overrides，且所有 source_uri 均为密文。
        let disk_text = fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap();
        assert!(!disk_text.contains("secret123"));
        assert!(!disk_text.contains("key=top"));
        let disk_val: serde_json::Value = serde_saphyr::from_str(&disk_text).unwrap();
        assert!(disk_val.get("overrides").is_none());
        for entry in disk_val["configs"].as_array().unwrap() {
            let uri = entry["source_uri"].as_str().unwrap();
            assert!(
                crypto::is_encrypted(uri),
                "磁盘 source_uri 必须为密文: {uri}"
            );
        }

        // 所有配置文件均已加密迁入 data/configs/（旧覆写采用 16 位数字随机文件名），旧目录已清理。
        assert!(!overrides_dir.exists());
        assert_ne!(cfg.configs[0].path, "data/configs/shared.yaml");
        assert!(cfg.configs[0].path.starts_with("data/configs/"));
        for idx in [0, 1, 3] {
            let file_name = Path::new(&cfg.configs[idx].path)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap();
            let stem = file_name.strip_suffix(".yaml").unwrap();
            assert_eq!(stem.len(), 16);
            assert!(stem.bytes().all(|byte| byte.is_ascii_digit()));
        }
        for entry in &cfg.configs {
            let content = fs::read_to_string(root.join(&entry.path)).unwrap();
            assert!(crypto::is_encrypted(&content));
        }
        assert_eq!(
            crypto::decrypt(
                &root,
                &fs::read_to_string(root.join(&cfg.configs[0].path)).unwrap()
            )
            .unwrap(),
            "from: override-high\n"
        );
        assert_eq!(
            crypto::decrypt(
                &root,
                &fs::read_to_string(root.join(&cfg.configs[2].path)).unwrap()
            )
            .unwrap(),
            "from: config\n"
        );

        // 二次加载保持幂等，不重复改写磁盘文件且解密结果一致。
        let disk_before_reload = fs::read(root.join(APP_CONFIG_PATH)).unwrap();
        let cfg_file_before_reload = fs::read(root.join(&cfg.configs[0].path)).unwrap();
        let reloaded = load(&root).unwrap();
        assert_eq!(
            fs::read(root.join(APP_CONFIG_PATH)).unwrap(),
            disk_before_reload
        );
        assert_eq!(
            fs::read(root.join(&reloaded.configs[0].path)).unwrap(),
            cfg_file_before_reload
        );
        assert_eq!(reloaded.configs.len(), 4);
        assert_eq!(
            reloaded.configs[0].source_uri,
            "https://example.com/override.yaml?key=top"
        );
        assert_eq!(
            reloaded.configs[2].source_uri,
            "https://example.com/base.yaml?token=secret123"
        );
    });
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
    let loaded = load(&root).unwrap();
    assert_eq!(
        loaded.configs[0].source_uri,
        "https://example.com/sub?token=old-secret"
    );
    assert!(key_file.exists());

    let backup_key = fs::read(&key_file).unwrap();
    let app_yaml_snapshot = fs::read(root.join(APP_CONFIG_PATH)).unwrap();
    let cfg_file_snapshot = fs::read(&cfg_path).unwrap();

    // 删除主密钥，复现密钥文件缺失场景。
    fs::remove_file(&key_file).unwrap();

    let load_err = load(&root).expect_err("主密钥缺失时必须阻止加载配置");
    assert!(load_err.contains("主密钥文件缺失"));
    assert!(!key_file.exists(), "加载失败时不得生成新主密钥");
    assert_eq!(
        fs::read(root.join(APP_CONFIG_PATH)).unwrap(),
        app_yaml_snapshot
    );
    assert_eq!(fs::read(&cfg_path).unwrap(), cfg_file_snapshot);

    // 阻止任何后续写入（app.yaml 写入与配置文件写入）。
    let write_cfg_err = write_config_file(&root, &AppConfig::default(), "禁止覆盖")
        .expect_err("缺失主密钥时必须阻止写入 app.yaml");
    assert!(write_cfg_err.contains("主密钥文件缺失"));
    let new_cfg_path = configs_dir.join("0000000000000002.yaml");
    let encrypt_cfg_err =
        crypto::encrypt(&root, "foo: bar\n").expect_err("缺失主密钥时必须阻止加密新配置文件");
    assert!(encrypt_cfg_err.contains("主密钥文件缺失"));
    assert!(!new_cfg_path.exists());
    assert!(!key_file.exists(), "写入被阻断时不得生成新主密钥");

    // 恢复旧主密钥后，不仅旧配置可正常解密，新写入也能用原密钥正常解密。
    fs::write(&key_file, &backup_key).unwrap();
    let recovered = load(&root).expect("恢复旧密钥后应能正常加载");
    assert_eq!(
        recovered.configs[0].source_uri,
        "https://example.com/sub?token=old-secret"
    );

    let encrypted_new_cfg = crypto::encrypt(&root, "proxies:\n  - name: new-node\n").unwrap();
    fs::write(&new_cfg_path, encrypted_new_cfg).unwrap();
    let mut updated = recovered;
    updated.configs.push(ConfigEntry {
        name: "新配置".into(),
        enabled: false,
        source_type: SourceType::Http,
        source_uri: "https://example.com/sub?token=new-secret".into(),
        sort: 1,
        path: format!("{CONFIGS_DIR}/0000000000000002.yaml"),
    });
    write_config_file(&root, &updated, "恢复后写入").unwrap();

    let reloaded = load(&root).unwrap();
    assert_eq!(
        reloaded.configs[1].source_uri,
        "https://example.com/sub?token=new-secret"
    );
    let decrypted_new_cfg =
        crypto::decrypt(&root, &fs::read_to_string(&new_cfg_path).unwrap()).unwrap();
    assert_eq!(decrypted_new_cfg, "proxies:\n  - name: new-node\n");
}

#[test]
fn missing_master_key_blocks_load_even_when_only_config_file_is_encrypted() {
    let root = tmp_root("missing_key_file_only");
    let key_file = root.join(crate::consts::MASTER_KEY_PATH);
    let configs_dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&configs_dir).unwrap();
    let cfg_path = configs_dir.join("0000000000000009.yaml");

    let encrypted = crypto::encrypt(&root, "mode: rule\n").unwrap();
    fs::write(&cfg_path, encrypted).unwrap();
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
    let err = load(&root).expect_err("仅配置文件为密文时缺少主密钥也必须阻止加载");
    assert!(err.contains("主密钥文件缺失"));
    assert!(!key_file.exists());
}

#[test]
fn corrupt_app_yaml_returns_error_without_overwriting_file() {
    let root = tmp_root("corrupt_yaml");
    let app_yaml = root.join(APP_CONFIG_PATH);
    let broken = "settings:\n  proxy:\n    port: [not-a-number\n";
    fs::write(&app_yaml, broken).unwrap();

    let err = load(&root).expect_err("损坏的 app.yaml 必须返回错误");
    assert!(err.contains("解析 app.yaml 失败"));
    assert_eq!(fs::read_to_string(&app_yaml).unwrap(), broken);
}

#[test]
fn invalid_schema_app_yaml_returns_error_without_overwriting_file() {
    let root = tmp_root("invalid_schema");
    let app_yaml = root.join(APP_CONFIG_PATH);
    let invalid = "proxy-status:\n  system: \"not-a-bool\"\n";
    fs::write(&app_yaml, invalid).unwrap();

    let err = load(&root).expect_err("结构非法的 app.yaml 必须返回错误");
    assert!(err.contains("反序列化 app.yaml 失败"));
    assert_eq!(fs::read_to_string(&app_yaml).unwrap(), invalid);
}

#[test]
fn legacy_override_missing_file_aborts_and_rolls_back_created_files() {
    let root = tmp_root("override_rollback");
    let configs_dir = root.join(CONFIGS_DIR);
    let overrides_dir = root.join("data/overrides");
    fs::create_dir_all(&configs_dir).unwrap();
    fs::create_dir_all(&overrides_dir).unwrap();

    let existing_override = overrides_dir.join("first.yaml");
    fs::write(&existing_override, "from: first\n").unwrap();

    let legacy = r#"overrides:
  - name: 存在覆写
    enabled: true
    source-type: file
    source-uri: C:\tmp\first.yaml
    sort: 0
    path: data/overrides/first.yaml
  - name: 缺失覆写
    enabled: true
    source-type: file
    source-uri: C:\tmp\missing.yaml
    sort: 1
    path: data/overrides/missing.yaml
"#;
    let app_yaml = root.join(APP_CONFIG_PATH);
    fs::write(&app_yaml, legacy).unwrap();

    crypto::with_test_key(random_test_key(), || {
        let err = load(&root).expect_err("旧覆写文件缺失时必须中止迁移");
        assert!(err.contains("旧覆写文件不存在"));
        assert!(existing_override.is_file(), "迁移失败后不得删除旧覆写文件");
        assert!(overrides_dir.is_dir(), "迁移失败后不得删除旧覆写目录");
        assert_eq!(
            fs::read_to_string(&app_yaml).unwrap(),
            legacy,
            "迁移失败后不得覆盖原 app.yaml"
        );
        let created_entries = fs::read_dir(&configs_dir)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            created_entries.is_empty(),
            "迁移中途失败必须回滚清理已新建的随机配置文件"
        );
    });
}

#[test]
fn migrates_non_random_configs_and_http_default_names_while_preserving_custom_and_file_names() {
    let root = tmp_root("non_random_configs_and_names");
    let configs_dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&configs_dir).unwrap();

    fs::write(configs_dir.join("token-file.yaml"), "a: 1\n").unwrap();
    fs::write(configs_dir.join("0000000000000010.yaml"), "b: 2\n").unwrap();
    fs::write(configs_dir.join("custom-old.yaml"), "c: 3\n").unwrap();
    fs::write(configs_dir.join("local-old.yaml"), "d: 4\n").unwrap();

    let raw = r#"configs:
  - name: token-file.yaml
    enabled: true
    source-type: http
    source-uri: https://example.com/sub/secret-token?k=1#frag
    sort: 0
    path: data/configs/token-file.yaml
  - name: secret-tail
    enabled: false
    source-type: http
    source-uri: https://example.com/api/secret-tail?auth=xyz#top
    sort: 1
    path: data/configs/0000000000000010.yaml
  - name: 自定义订阅名
    enabled: false
    source-type: http
    source-uri: https://example.com/sub/other-token
    sort: 2
    path: data/configs/custom-old.yaml
  - name: local-old.yaml
    enabled: false
    source-type: file
    source-uri: C:\configs\local-old.yaml
    sort: 3
    path: data/configs/local-old.yaml
"#;
    fs::write(root.join(APP_CONFIG_PATH), raw).unwrap();

    crypto::with_test_key(random_test_key(), || {
        let cfg = load(&root).unwrap();
        assert_eq!(cfg.configs.len(), 4);

        for entry in &cfg.configs {
            let file_name = Path::new(&entry.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                is_random_file_name(file_name),
                "迁移后所有配置路径必须为 16 位随机文件名: {}",
                entry.path
            );
            assert!(root.join(&entry.path).is_file());
        }

        // 旧非随机文件均在 app.yaml 提交后清理。
        assert!(!configs_dir.join("token-file.yaml").exists());
        assert!(!configs_dir.join("custom-old.yaml").exists());
        assert!(!configs_dir.join("local-old.yaml").exists());

        // HTTP 匹配旧非随机文件名或旧 URL 末段的名称替换为随机文件名。
        assert!(is_random_file_name(&cfg.configs[0].name));
        assert!(!cfg.configs[0].name.contains("token-file"));
        assert_eq!(cfg.configs[1].name, "0000000000000010.yaml");
        // 用户自定义 HTTP 名称与本地 File 名称均保留。
        assert_eq!(cfg.configs[2].name, "自定义订阅名");
        assert_eq!(cfg.configs[3].name, "local-old.yaml");

        // 二次加载幂等。
        let snapshot = fs::read(root.join(APP_CONFIG_PATH)).unwrap();
        let reloaded = load(&root).unwrap();
        assert_eq!(fs::read(root.join(APP_CONFIG_PATH)).unwrap(), snapshot);
        assert_eq!(reloaded.configs[0].name, cfg.configs[0].name);
        assert_eq!(reloaded.configs[3].name, "local-old.yaml");
    });
}

#[test]
fn encrypt_plaintext_configs_dir_skips_residual_tmp_files() {
    let root = tmp_root("skip_tmp_files");
    let configs_dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&configs_dir).unwrap();

    let tmp_file = configs_dir.join(".0000000000000001.yaml.123.0.tmp");
    let plain_file = configs_dir.join("0000000000000001.yaml");
    fs::write(&tmp_file, "partial-temp-content").unwrap();
    fs::write(&plain_file, "mode: rule\n").unwrap();

    crypto::with_test_key(random_test_key(), || {
        encrypt_plaintext_configs_dir(&root, &[]).unwrap();
        assert_eq!(
            fs::read_to_string(&tmp_file).unwrap(),
            "partial-temp-content"
        );
        let encrypted = fs::read_to_string(&plain_file).unwrap();
        assert!(crypto::is_encrypted(&encrypted));
        assert_eq!(crypto::decrypt(&root, &encrypted).unwrap(), "mode: rule\n");
    });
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
                        let _ = try_update(|cfg| {
                            cfg.settings.tun.mtu = 1400 + step;
                        });
                    } else if worker == 1 {
                        let _ = persist_tun_settings(TunConfig {
                            mtu: 1500 + step,
                            ..TunConfig::default()
                        });
                    } else {
                        persist_latest_config("并发测试");
                    }
                }
            })
        })
        .collect::<Vec<_>>();

    for handle in handles {
        handle.join().expect("并发落盘线程不应 panic 或死锁");
    }

    let reloaded = load(&root).expect("并发写盘后 app.yaml 必须完整可解析");
    assert!(reloaded.settings.tun.mtu >= 1400);
}

#[test]
fn block_quic_proxy_defaults_true_for_legacy_yaml_and_roundtrips() {
    let root = tmp_root("block_quic_proxy_roundtrip");
    let legacy = "settings:\n  proxy:\n    port: 7891\n";
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();

    let loaded = load(&root).unwrap();
    assert!(loaded.settings.proxy.block_quic_proxy);
    assert_eq!(loaded.settings.proxy.port, 7891);

    let mut updated = loaded;
    updated.settings.proxy.block_quic_proxy = false;
    write_config_file(&root, &updated, "测试关闭 QUIC 拦截").unwrap();

    let raw = fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap();
    assert!(raw.contains("block_quic_proxy: false"));
    let reloaded = load(&root).unwrap();
    assert!(!reloaded.settings.proxy.block_quic_proxy);
}

#[test]
fn settings_and_sub_sections_support_structural_equality() {
    let base = Settings::default();
    let mut changed = base.clone();
    assert_eq!(base, changed);

    changed.app.silent_start = true;
    assert_ne!(base, changed);
    changed.app = AppSettings::default();
    assert_eq!(base, changed);

    changed.proxy.block_quic_proxy = false;
    assert_ne!(base, changed);
    changed.proxy.block_quic_proxy = true;
    assert_eq!(base, changed);

    changed.clash.ipv6 = false;
    assert_ne!(base, changed);
    changed.clash = ClashSettings::default();
    assert_eq!(base, changed);

    changed.tun.mtu = 1400;
    assert_ne!(base, changed);
}

#[test]
fn unchanged_snake_case_app_yaml_keeps_exact_ciphertext_nonce() {
    let root = tmp_root("unchanged_nonce");
    fs::create_dir_all(root.join(CONFIGS_DIR)).unwrap();
    crypto::with_test_key(random_test_key(), || {
        let cfg_rel = format!("{CONFIGS_DIR}/0000000000000001.yaml");
        let cipher_yaml = crypto::encrypt(&root, "proxies: []\n").unwrap();
        fs::write(root.join(&cfg_rel), cipher_yaml).unwrap();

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
        let after = fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap();
        assert_eq!(after, before, "未发生迁移的 snake_case app.yaml 不应重写");
    });
}

#[test]
fn missing_app_yaml_does_not_overwrite_existing_probe_config() {
    let root = tmp_root("missing_app_keeps_probe");
    let custom_probe = "enabled: true\nprobe_proxy: KeepMe\nconnect_timeout_seconds: 8\n";
    fs::write(root.join(PROBE_CONFIG_PATH), custom_probe).unwrap();

    load(&root).unwrap();
    assert!(root.join(APP_CONFIG_PATH).is_file());
    assert_eq!(
        fs::read_to_string(root.join(PROBE_CONFIG_PATH)).unwrap(),
        custom_probe
    );
}

#[test]
fn legacy_settings_probe_null_removes_key_without_creating_probe_config() {
    let root = tmp_root("probe_null");
    let content = "proxy_status:\n  system: false\n  tun: false\nsettings:\n  probe: null\n";
    fs::write(root.join(APP_CONFIG_PATH), content).unwrap();

    load(&root).unwrap();
    assert!(!root.join(PROBE_CONFIG_PATH).exists());
    let rewritten: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(APP_CONFIG_PATH)).unwrap()).unwrap();
    assert!(rewritten["settings"].get("probe").is_none());
}

#[test]
fn legacy_probe_migration_normalizes_malformed_fields_and_preserves_existing_file() {
    let root = tmp_root("probe_normalize");
    let legacy = r#"settings:
  probe:
    enabled: true
    probe_proxy: "   "
    connect_timeout_seconds: 99
    low_speed: "bad-type"
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();
    load(&root).unwrap();

    let disk_probe: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(PROBE_CONFIG_PATH)).unwrap()).unwrap();
    assert_eq!(disk_probe["enabled"].as_bool(), Some(false));
    assert!(disk_probe["probe_proxy"].is_null());
    assert_eq!(disk_probe["connect_timeout_seconds"].as_u64(), Some(3));
    assert_eq!(disk_probe["low_speed"]["window_seconds"].as_u64(), Some(5));
    assert_eq!(
        disk_probe["low_speed"]["direct_kb_per_second"].as_u64(),
        Some(50)
    );
    assert_eq!(
        disk_probe["low_speed"]["proxy_kb_per_second"].as_u64(),
        Some(500)
    );

    // 若 probe-config.yaml 已存在，迁移时保留既有文件不覆盖。
    let root2 = tmp_root("probe_existing_preserved");
    let existing = "enabled: true\nprobe_proxy: KeepProxy\nconnect_timeout_seconds: 9\n";
    fs::write(root2.join(PROBE_CONFIG_PATH), existing).unwrap();
    fs::write(
        root2.join(APP_CONFIG_PATH),
        "settings:\n  probe:\n    enabled: false\n",
    )
    .unwrap();
    load(&root2).unwrap();
    assert_eq!(
        fs::read_to_string(root2.join(PROBE_CONFIG_PATH)).unwrap(),
        existing
    );
}

#[test]
fn legacy_probe_migration_rolls_back_created_file_on_write_error() {
    let root = tmp_root("probe_rollback");
    // 构造合法 settings.probe + 已存在遗留 override 缺失场景，验证回滚后无残留文件。
    let overrides_dir = root.join("data/overrides");
    fs::create_dir_all(&overrides_dir).unwrap();
    fs::write(overrides_dir.join("ok.yaml"), "proxies: []\n").unwrap();
    let legacy = r#"overrides:
  - name: 存在
    enabled: true
    source_type: file
    source_uri: C:\tmp\ok.yaml
    sort: 0
    path: data/overrides/ok.yaml
  - name: 缺失
    enabled: true
    source-type: file
    source-uri: C:\tmp\miss.yaml
    sort: 1
    path: data/overrides/miss.yaml
settings:
  probe:
    enabled: true
    probe_proxy: NodeA
"#;
    fs::write(root.join(APP_CONFIG_PATH), legacy).unwrap();
    crypto::with_test_key(random_test_key(), || {
        assert!(load(&root).is_err());
        assert!(!root.join(PROBE_CONFIG_PATH).exists());
    });
}

#[test]
fn dual_snake_and_kebab_keys_prefer_snake_case() {
    let root = tmp_root("prefer_snake");
    let content = r#"proxy_status:
  system: true
  tun: false
proxy-status:
  system: false
  tun: true
settings:
  proxy:
    allow_lan: true
    allow-lan: false
  clash:
    log_level: info
    log-level: error
"#;
    fs::write(root.join(APP_CONFIG_PATH), content).unwrap();
    let cfg = load(&root).unwrap();
    assert!(cfg.proxy_status.system);
    assert!(!cfg.proxy_status.tun);
    assert!(cfg.settings.proxy.allow_lan);
    assert_eq!(cfg.settings.clash.log_level, LogLevel::Info);
}
