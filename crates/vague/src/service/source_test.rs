use super::*;
use crate::consts::CONFIGS_DIR;
use std::fs;

fn temp_root(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("vague_source_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("创建测试目录失败");
    path
}

#[test]
fn generates_and_validates_16_digit_random_file_names() {
    let generated = random_file_name();
    assert_eq!(generated.len(), 21);
    assert!(generated.ends_with(".yaml"));
    assert!(is_random_file_name(&generated));

    assert!(is_random_file_name("0000000000000001.yaml"));
    assert!(!is_random_file_name("123456789012345.yaml"));
    assert!(!is_random_file_name("12345678901234567.yaml"));
    assert!(!is_random_file_name("123456789012345a.yaml"));
    assert!(!is_random_file_name("1234567890123456.yml"));
    assert!(!is_random_file_name("secret-token.yaml"));
}

#[test]
fn default_name_for_path_reuses_random_name_and_masks_legacy_paths() {
    let random_path = "data/configs/0123456789012345.yaml";
    assert_eq!(default_name_for_path(random_path), "0123456789012345.yaml");

    let legacy_name = default_name_for_path("data/configs/secret-token-xyz.yaml");
    assert!(is_random_file_name(&legacy_name));
    assert!(!legacy_name.contains("secret-token-xyz"));

    assert_eq!(
        display_name_for_path("data/configs/0123456789012345.yaml"),
        "0123456789012345.yaml"
    );
    assert_eq!(display_name_for_path(""), "未命名配置");
}

#[test]
fn requires_source_content_object() {
    assert!(validate_yaml("foo: bar\n").is_ok());
    assert!(validate_yaml("\n").is_err());
    assert!(validate_yaml("- value\n").is_err());
}

#[test]
fn yaml_parse_diagnostic_does_not_include_remote_credentials() {
    let payload = "proxy: [\n  - name: remote-node\n    password: remote-node-psk-sentinel\n";
    let error = validate_yaml(payload).expect_err("非法 YAML 应校验失败");

    assert_eq!(error, "YAML 解析失败");
    assert!(!error.contains("remote-node-psk-sentinel"));
}

#[test]
fn rejects_duplicate_source_uri() {
    let entries = [("data/configs/one.yaml", " https://example.com/shared.yaml ")];
    assert!(
        ensure_unique_source_uri(
            entries.iter().copied(),
            "",
            "https://example.com/shared.yaml"
        )
        .is_err()
    );
}

#[test]
fn allows_editing_current_source_uri() {
    let entries = [("data/configs/one.yaml", "https://example.com/shared.yaml")];
    assert!(
        ensure_unique_source_uri(
            entries.iter().copied(),
            "data/configs/one.yaml",
            " https://example.com/shared.yaml ",
        )
        .is_ok()
    );
}

#[test]
fn rejects_editing_to_another_entry_source_uri() {
    let entries = [
        ("data/configs/one.yaml", "https://example.com/one.yaml"),
        ("data/configs/two.yaml", "https://example.com/two.yaml"),
    ];
    assert!(
        ensure_unique_source_uri(
            entries.iter().copied(),
            "data/configs/one.yaml",
            " https://example.com/two.yaml ",
        )
        .is_err()
    );
}

#[test]
fn isolates_internal_paths_and_rejects_traversal() {
    let root = Path::new("C:\\vague");
    assert!(safe_internal_path(root, CONFIGS_DIR, &format!("{CONFIGS_DIR}/demo.yaml")).is_ok());
    assert!(safe_internal_path(root, CONFIGS_DIR, &format!("{CONFIGS_DIR}/../app.yaml")).is_err());
    assert!(safe_internal_path(root, CONFIGS_DIR, "C:\\other.yaml").is_err());
    assert!(safe_internal_path(root, CONFIGS_DIR, "data/other/demo.yaml").is_err());
    assert!(safe_internal_path(root, CONFIGS_DIR, CONFIGS_DIR).is_err());
    assert!(safe_internal_path(root, CONFIGS_DIR, &format!("{CONFIGS_DIR}/")).is_err());
    assert!(safe_internal_path(root, CONFIGS_DIR, &format!("{CONFIGS_DIR}/.")).is_err());
}

#[test]
fn generates_unique_random_internal_paths() {
    let root = temp_root("unique");
    let first = unique_internal_path(&root, CONFIGS_DIR).expect("生成首个路径失败");
    let first_name = first.file_name().unwrap().to_str().unwrap();
    assert!(is_random_file_name(first_name));
    fs::write(&first, "foo: 1\n").expect("写入测试副本失败");

    let second = unique_internal_path(&root, CONFIGS_DIR).expect("生成第二个路径失败");
    let second_name = second.file_name().unwrap().to_str().unwrap();
    assert!(is_random_file_name(second_name));
    assert_ne!(first, second);
}

#[test]
fn write_internal_encrypts_file_on_disk() {
    let root = temp_root("write_encrypted");
    let path = root.join(CONFIGS_DIR).join("secret.yaml");
    let mut key = [0_u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut key);

    crypto::with_test_key(key, || {
        write_internal(&root, &path, "proxies:\n  - name: node1\n").unwrap();
        let disk = fs::read_to_string(&path).unwrap();
        assert!(crypto::is_encrypted(&disk));
        assert!(!disk.contains("node1"));
        assert_eq!(
            crypto::decrypt(&root, &disk).unwrap(),
            "proxies:\n  - name: node1\n"
        );
    });
}

#[test]
fn write_internal_blocks_when_ciphertext_exists_and_master_key_is_missing() {
    let root = temp_root("write_missing_key");
    let existing = root.join(CONFIGS_DIR).join("0000000000000001.yaml");
    let next = root.join(CONFIGS_DIR).join("0000000000000002.yaml");
    let key_file = root.join(crate::consts::MASTER_KEY_PATH);

    write_internal(&root, &existing, "mode: rule\n").unwrap();
    fs::remove_file(&key_file).unwrap();

    let err = write_internal(&root, &next, "mode: direct\n")
        .expect_err("存在密文但缺少主密钥时必须阻止写入内部副本");
    assert!(err.contains("主密钥文件缺失"));
    assert!(!next.exists());
    assert!(!key_file.exists());
}

#[test]
fn write_internal_replaces_atomically_without_leaving_temp_files() {
    let root = temp_root("write_atomic");
    let path = root.join(CONFIGS_DIR).join("0000000000000001.yaml");
    let mut key = [0_u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut key);

    crypto::with_test_key(key, || {
        write_internal(&root, &path, "mode: rule\n").unwrap();
        write_internal(&root, &path, "mode: global\n").unwrap();
        let disk = fs::read_to_string(&path).unwrap();
        assert_eq!(crypto::decrypt(&root, &disk).unwrap(), "mode: global\n");
        let files = fs::read_dir(root.join(CONFIGS_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert_eq!(files, vec!["0000000000000001.yaml"]);
    });
}

#[test]
fn update_all_outcomes_reports_core_changed_independently_of_other_failures() {
    let root = temp_root("update_all_outcome");

    // 有启用配置成功且核心联动成功，即便其余配置失败也保留 core_changed = true。
    let outcome = finalize_update_all_outcomes_with_enabled(
        &root,
        vec![
            (0, "失败源".into(), Err("下载超时".into())),
            (1, "成功启用源".into(), Ok(())),
        ],
        true,
        |_| Ok(()),
    );
    assert!(outcome.core_changed);
    assert!(outcome.result.is_err());

    // 全成功且有启用配置联动成功 -> Ok + core_changed = true。
    let ok_outcome = finalize_update_all_outcomes_with_enabled(
        &root,
        vec![(0, "启用源".into(), Ok(()))],
        true,
        |_| Ok(()),
    );
    assert!(ok_outcome.core_changed);
    assert!(ok_outcome.result.is_ok());

    // 仅禁用配置更新 -> 不触发核心联动，core_changed = false。
    let disabled_only = finalize_update_all_outcomes_with_enabled(
        &root,
        vec![(0, "禁用源".into(), Ok(()))],
        false,
        |_| panic!("仅禁用配置不得触发核心联动"),
    );
    assert!(!disabled_only.core_changed);
    assert!(disabled_only.result.is_ok());

    // 核心联动失败 -> core_changed = false，且汇总错误。
    let core_err = finalize_update_all_outcomes_with_enabled(
        &root,
        vec![(0, "启用源".into(), Ok(()))],
        true,
        |_| Err("合并失败".into()),
    );
    assert!(!core_err.core_changed);
    assert!(
        core_err
            .result
            .unwrap_err()
            .contains("核心联动失败：合并失败")
    );
}

#[test]
fn remove_internal_copy_ignores_missing_and_removes_existing() {
    let root = temp_root("remove_copy");
    let target = root.join("0000000000000001.yaml");
    assert!(remove_internal_copy(&target).is_none());

    fs::write(&target, "mode: rule\n").unwrap();
    assert!(remove_internal_copy(&target).is_none());
    assert!(!target.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn backup_and_rollback_internal_copy_handle_edit_and_create() {
    let root = temp_root("rollback_copy");
    let existing = root.join("existing.yaml");
    assert!(backup_internal_bytes(&existing).is_none());

    fs::write(&existing, "old-bytes").unwrap();
    let backup = backup_internal_bytes(&existing).expect("应读取到原文件字节");
    assert_eq!(backup, b"old-bytes");

    fs::write(&existing, "new-bytes").unwrap();
    rollback_internal_copy(&existing, true, Some(&backup));
    assert_eq!(fs::read(&existing).unwrap(), b"old-bytes");

    let created = root.join("created.yaml");
    fs::write(&created, "temp").unwrap();
    rollback_internal_copy(&created, false, None);
    assert!(!created.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn read_and_write_local_source_file_round_trip_and_report_errors() {
    let root = temp_root("local_source");
    let file = root.join("source.yaml");

    write_local_source_file(&file, "mode: rule\n").expect("写入源文件应成功");
    assert_eq!(read_local_source_file(&file).unwrap(), "mode: rule\n");

    let missing = root.join("missing.yaml");
    assert!(
        read_local_source_file(&missing)
            .unwrap_err()
            .contains("读取源文件失败")
    );
    let _ = fs::remove_dir_all(&root);
}
