use super::*;
use std::fs;

fn tmp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vague_proxy_cfg_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("data")).expect("创建测试目录失败");
    dir
}

#[test]
fn creates_default_proxy_config_file_when_missing() {
    let root = tmp_root("missing");
    let cfg = load(&root).unwrap();
    let path = root.join(PROXY_CONFIG_PATH);
    assert!(path.exists(), "缺失时应落盘默认 proxy-config.yaml");
    assert_eq!(cfg, ProxyConfig::default());

    let serialized: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(serialized.get("proxy").is_some());
    assert!(serialized.get("tun").is_some());
    assert!(serialized.get("dns").is_some());
    assert!(serialized.get("routing_mode").is_some());
    assert!(serialized.get("settings").is_none());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn persists_updates_and_rejects_invalid_dns() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_root("persist");
    init_test_state(&root);

    try_update(|cfg| {
        cfg.proxy.port = 7895;
        cfg.tun.mtu = 1400;
        cfg.dns.default_dns = vec!["223.5.5.5".to_owned()];
    })
    .unwrap();
    let reloaded = load(&root).unwrap();
    assert_eq!(reloaded.proxy.port, 7895);
    assert_eq!(reloaded.tun.mtu, 1400);
    assert_eq!(reloaded.dns.default_dns, vec!["223.5.5.5"]);

    assert!(try_update(|cfg| cfg.dns.default_dns.clear()).is_err());
    assert_eq!(get().dns.default_dns, vec!["223.5.5.5"]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn concurrent_try_update_and_persist_tun_do_not_deadlock_or_corrupt() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_root("concurrent_persist");
    init_test_state(&root);

    let handles = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                for step in 0..8_u32 {
                    if worker % 2 == 0 {
                        let _ = try_update(|cfg| cfg.tun.mtu = 1400 + step);
                    } else if worker == 1 {
                        let _ = persist_tun_settings(TunConfig {
                            mtu: 1500 + step,
                            ..TunConfig::default()
                        });
                    } else {
                        assert!(try_update(|cfg| cfg.proxy.port = 7900 + step as u16).is_ok());
                    }
                }
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        handle.join().expect("并发落盘线程不应 panic 或死锁");
    }
    assert!(load(&root).unwrap().tun.mtu >= 1400);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn block_quic_proxy_defaults_true_for_legacy_yaml_and_roundtrips() {
    let root = tmp_root("block_quic_proxy_roundtrip");
    fs::write(
        root.join(PROXY_CONFIG_PATH),
        "proxy:\n  port: 7891\n",
    )
    .unwrap();
    let loaded = load(&root).unwrap();
    assert!(loaded.proxy.block_quic_proxy);
    assert_eq!(loaded.proxy.port, 7891);

    let mut updated = loaded;
    updated.proxy.block_quic_proxy = false;
    write_file(&root, &updated, "测试关闭 QUIC 拦截").unwrap();
    assert!(
        fs::read_to_string(root.join(PROXY_CONFIG_PATH))
            .unwrap()
            .contains("block_quic_proxy: false")
    );
    assert!(!load(&root).unwrap().proxy.block_quic_proxy);
    let _ = fs::remove_dir_all(&root);
}
