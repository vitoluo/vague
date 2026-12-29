use super::*;

#[test]
fn encrypt_and_decrypt_round_trip_with_random_nonces() {
    let key = generate_random_key();
    let samples = [
        "",
        "https://example.com/sub?token=abc",
        "mode: rule\n名称: 测试\n",
    ];

    for sample in samples {
        let first = encrypt_with_key(&key, sample).expect("首次加密失败");
        let second = encrypt_with_key(&key, sample).expect("二次加密失败");

        assert!(is_encrypted(&first));
        assert!(is_encrypted(&second));
        assert_ne!(first, second, "每次加密必须使用独立随机 nonce");
        assert_eq!(decrypt_with_key(&key, &first).unwrap(), sample);
        assert_eq!(decrypt_with_key(&key, &second).unwrap(), sample);
    }
}

#[test]
fn detects_encrypted_prefix_and_plaintext() {
    assert!(!is_encrypted("https://example.com/sub.yaml"));
    assert!(!is_encrypted("enc:v2:abc"));
    assert!(is_encrypted("enc:v1:abc"));
}

#[test]
fn rejects_tampered_ciphertext_or_tag() {
    let key = generate_random_key();
    let encrypted = encrypt_with_key(&key, "secret-payload").unwrap();
    let encoded = encrypted.strip_prefix(ENCRYPTED_PREFIX).unwrap();
    let mut raw = BASE64_STANDARD.decode(encoded).unwrap();

    // 篡改密文主体或尾部认证 tag。
    let last_index = raw.len() - 1;
    raw[last_index] ^= 0x01;
    let tampered_tag = format!("{ENCRYPTED_PREFIX}{}", BASE64_STANDARD.encode(&raw));
    assert!(decrypt_with_key(&key, &tampered_tag).is_err());

    raw[last_index] ^= 0x01;
    raw[NONCE_LEN] ^= 0x80;
    let tampered_body = format!("{ENCRYPTED_PREFIX}{}", BASE64_STANDARD.encode(&raw));
    assert!(decrypt_with_key(&key, &tampered_body).is_err());
}

#[test]
fn rejects_wrong_key_and_malformed_inputs() {
    let key_a = generate_random_key();
    let mut key_b = key_a;
    key_b[0] ^= 0xff;

    let encrypted = encrypt_with_key(&key_a, "hello").unwrap();
    assert!(decrypt_with_key(&key_b, &encrypted).is_err());
    assert!(decrypt_with_key(&key_a, "plaintext").is_err());
    assert!(decrypt_with_key(&key_a, "enc:v1:not-valid-base64!").is_err());
    assert!(decrypt_with_key(&key_a, "enc:v1:AAAA").is_err());
}

#[test]
fn with_test_key_and_decrypt_if_needed_work_end_to_end() {
    let key = generate_random_key();
    let root = Path::new("unused-test-root");

    with_test_key(key, || {
        let encrypted = encrypt(root, "https://example.com/config.yaml").unwrap();
        assert!(is_encrypted(&encrypted));
        assert_eq!(
            decrypt_if_needed(root, &encrypted).unwrap(),
            "https://example.com/config.yaml"
        );
        assert_eq!(
            decrypt_if_needed(root, "plain-yaml: true\n").unwrap(),
            "plain-yaml: true\n"
        );
    });
}

fn tmp_crypto_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vague_crypto_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(CONFIGS_DIR)).expect("创建测试目录失败");
    dir
}

#[test]
fn missing_master_key_blocks_decrypt_and_encrypt_when_ciphertext_exists_and_recovers_with_old_key()
{
    let root = tmp_crypto_root("missing_key_blocks");
    let key_file = root.join(MASTER_KEY_PATH);
    let config_file = root.join(CONFIGS_DIR).join("0000000000000001.yaml");

    let original_cipher = encrypt(&root, "proxies:\n  - name: node-old\n").unwrap();
    fs::write(&config_file, &original_cipher).unwrap();
    assert!(key_file.exists());
    let backup_key = fs::read(&key_file).unwrap();

    // 模拟主密钥文件缺失。
    fs::remove_file(&key_file).unwrap();
    assert!(!key_file.exists());

    // 解密已有密文时失败，且不会生成新密钥文件。
    let decrypt_err = decrypt(&root, &original_cipher).expect_err("缺少主密钥时解密必须失败");
    assert!(decrypt_err.contains("主密钥文件缺失"));
    assert!(!key_file.exists(), "解密失败时禁止生成新密钥");

    // 存在已有密文时，check_master_key 与新加密写入同样被阻止且不会生成新密钥。
    let check_err = check_master_key(&root).expect_err("存在密文但缺少主密钥时检查必须失败");
    assert!(check_err.contains("主密钥文件缺失"));
    let encrypt_err = encrypt(&root, "proxies:\n  - name: node-new\n")
        .expect_err("存在密文但缺少主密钥时禁止加密");
    assert!(encrypt_err.contains("主密钥文件缺失"));
    assert!(!key_file.exists(), "已有密文时禁止生成新密钥");

    // 恢复原主密钥后，旧密文和新写入都可以正常加解密。
    fs::write(&key_file, &backup_key).unwrap();
    check_master_key(&root).expect("恢复旧密钥后检查应通过");
    assert_eq!(
        decrypt(&root, &original_cipher).unwrap(),
        "proxies:\n  - name: node-old\n"
    );
    let new_cipher = encrypt(&root, "proxies:\n  - name: node-new\n").unwrap();
    assert_eq!(
        decrypt(&root, &new_cipher).unwrap(),
        "proxies:\n  - name: node-new\n"
    );
}

#[test]
fn app_yaml_has_ciphertext_detects_source_uri() {
    let cipher = format!("{ENCRYPTED_PREFIX}dummy");
    let root = tmp_crypto_root("cipher_detect_source_uri");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(
        root.join(APP_CONFIG_PATH),
        format!("configs:\n  - name: test\n    source_uri: \"{cipher}\"\n"),
    )
    .unwrap();
    assert!(
        app_yaml_has_ciphertext(&root).unwrap(),
        "应检测到 source_uri 密文"
    );
}

#[test]
fn check_master_key_skips_ciphertext_scan_when_key_exists_or_cached() {
    let root = tmp_crypto_root("skip_scan_when_key_exists");
    let key_file = root.join(MASTER_KEY_PATH);
    let _ = encrypt(&root, "seed").unwrap();
    assert!(key_file.exists());

    // 将 app.yaml 占位为目录：若触发密文扫描，read_to_string 会立即报错。
    fs::create_dir_all(root.join(APP_CONFIG_PATH)).unwrap();

    // 命中内存缓存时不触发密文扫描。
    check_master_key(&root).expect("主密钥已缓存时不应触发密文扫描");

    // 清除缓存后命中磁盘主密钥，同样不应触发密文扫描。
    {
        let mut cache = key_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.remove(&cache_key_for(&root));
        cache.remove(&root);
    }
    check_master_key(&root).expect("主密钥已存在时不应触发密文扫描");

    // 移除主密钥后必须触发扫描（目录占位将导致报错），验证探针有效。
    fs::remove_file(&key_file).unwrap();
    let err = check_master_key(&root).expect_err("主密钥缺失时应触发密文扫描");
    assert!(err.contains("读取 app.yaml 失败"));
}

#[test]
fn check_master_key_errors_on_corrupted_key_without_ciphertext() {
    let root = tmp_crypto_root("corrupted_key_no_cipher");
    let key_file = root.join(MASTER_KEY_PATH);
    fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    // 写入非 32 字节载荷，确保三端（Windows DPAPI / Unix 明文长度校验）均触发报错。
    fs::write(&key_file, b"corrupted-key").unwrap();

    let err = check_master_key(&root).expect_err("主密钥损坏时即使无密文也必须直接报错");
    assert!(!err.contains("主密钥文件缺失"));
}

#[test]
fn check_master_key_allows_missing_key_without_ciphertext_and_does_not_create_key() {
    let root = tmp_crypto_root("missing_key_no_cipher");
    let key_file = root.join(MASTER_KEY_PATH);
    assert!(!key_file.exists());

    check_master_key(&root).expect("无密文且主密钥缺失时应放行");
    assert!(!key_file.exists(), "check_master_key 不得创建主密钥文件");
}
