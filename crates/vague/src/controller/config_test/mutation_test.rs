use crate::app::config::{ConfigEntry, SourceType};

use super::super::{
    build_entry, combine_update_all_outcome, delete_entry_outcome_with, delete_entry_with,
    display_name, reorder_with, save_entry_with, toggle_enabled_with, update_entry_with,
};
use super::entry;

#[test]
fn editing_preserves_enabled_sort_and_path_identity() {
    let mut existing = entry("stable", 6);
    existing.enabled = true;
    let updated = build_entry(
        Some(&existing),
        "新名称",
        SourceType::Http,
        "https://example.com/new.yaml",
        existing.path.clone(),
        99,
    );
    assert_eq!(updated.name, "新名称");
    assert_eq!(updated.source_type, SourceType::Http);
    assert_eq!(updated.source_uri, "https://example.com/new.yaml");
    assert!(updated.enabled);
    assert_eq!(updated.sort, 6);
    assert_eq!(updated.path, "stable");
}

#[test]
fn blank_name_uses_random_file_name_without_leaking_source_token() {
    let path = "data/configs/0123456789012345.yaml".to_string();
    let created = build_entry(
        None,
        "   ",
        SourceType::Http,
        "https://example.com/sub/secret-token-xyz",
        path,
        0,
    );
    assert_eq!(created.name, "0123456789012345.yaml");
    assert!(!created.name.contains("secret-token-xyz"));
    assert_eq!(display_name(&created), "0123456789012345.yaml");
}

#[test]
fn blank_name_on_legacy_path_generates_new_random_name_without_leaking_tokens() {
    let existing = entry("data/configs/secret-token-xyz.yaml", 2);
    let updated = build_entry(
        Some(&existing),
        "",
        SourceType::Http,
        "https://example.com/sub/another-secret-token",
        existing.path.clone(),
        9,
    );
    assert!(crate::controller::common::source::is_random_file_name(
        &updated.name
    ));
    assert!(!updated.name.contains("secret-token-xyz"));
    assert!(!updated.name.contains("another-secret-token"));
}

#[test]
fn save_entry_rolls_back_new_and_edited_files_when_metadata_commit_fails() {
    let root = std::env::temp_dir().join(format!("vague_ctrl_cfg_rollback_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let configs_dir = root.join(crate::consts::CONFIGS_DIR);
    std::fs::create_dir_all(&configs_dir).unwrap();

    let mut key = [0_u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut key);
    crate::app::crypto::with_test_key(key, || {
        // 新增失败：必须删除新建的孤儿文件。
        let add_err = save_entry_with(
            &root, "", "新配置", SourceType::File, "C:\\tmp\\a.yaml", "mode: rule\n",
            Vec::new(), |_, _| Err("模拟写入 app.yaml 失败".to_string()), |_| Ok(()),
        )
        .expect_err("元数据提交失败应返回错误");
        assert!(add_err.contains("模拟写入 app.yaml 失败"));
        assert!(std::fs::read_dir(&configs_dir).unwrap().next().is_none(), "新增提交失败时必须清理新建副本");

        // 编辑失败：必须恢复原密文内容。
        let existing_rel = format!("{}/0000000000000001.yaml", crate::consts::CONFIGS_DIR);
        let existing_abs = root.join(&existing_rel);
        crate::controller::common::source::write_internal(&root, &existing_abs, "mode: old\n").unwrap();
        let original_bytes = std::fs::read(&existing_abs).unwrap();
        let existing = ConfigEntry { name: "旧配置".to_string(), ..entry(&existing_rel, 0) };
        let edit_err = save_entry_with(
            &root, &existing_rel, "编辑后", SourceType::File, "C:\\tmp\\old.yaml",
            "mode: new\n", vec![existing], |_, _| Err("模拟编辑提交失败".to_string()), |_| Ok(()),
        )
        .expect_err("编辑元数据提交失败应返回错误");
        assert!(edit_err.contains("模拟编辑提交失败"));
        assert_eq!(std::fs::read(&existing_abs).unwrap(), original_bytes, "编辑提交失败时必须回滚恢复原密文");
    });
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn delete_entry_still_refreshes_core_when_local_file_removal_fails() {
    let root = std::env::temp_dir().join(format!("vague_ctrl_cfg_delete_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(crate::consts::CONFIGS_DIR)).unwrap();

    let mut active = entry(&format!("{}/0000000000000001.yaml", crate::consts::CONFIGS_DIR), 0);
    active.enabled = true;

    let mut core_refreshed = false;
    let warning = delete_entry_with(
        &root, &active.path, vec![active.clone()], |_| Ok(()),
        |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "文件被占用")),
        |_| { core_refreshed = true; Ok(()) },
    )
    .expect("副本删除失败但核心联动成功时应返回告警结果");
    assert!(core_refreshed && warning.is_some_and(|m| m.contains("删除内部副本失败")));

    // 文件已不存在时忽略 NotFound，不报告告警。
    let mut not_found_refreshed = false;
    let active_path = active.path.clone();
    let ok_none = delete_entry_with(
        &root, &active_path, vec![active], |_| Ok(()),
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "不存在")),
        |_| { not_found_refreshed = true; Ok(()) },
    )
    .expect("NotFound 应视为清理成功");
    assert!(not_found_refreshed && ok_none.is_none());
    let _ = std::fs::remove_dir_all(&root);
}

fn assert_entry_points_preserve_flags(
    root: &std::path::Path,
    p1: &str,
    e1: &ConfigEntry,
    e2: &ConfigEntry,
) {
    let (res, changed) = toggle_enabled_with(root, p1, vec![e1.clone(), e2.clone()], |_| Ok(()), |_| Ok(()));
    assert!(res.is_ok() && changed);
    let (res, changed) = reorder_with(root, p1, 1, vec![e1.clone(), e2.clone()], |_| Ok(()), |_| Ok(()));
    assert!(res.is_ok() && changed);
    let changed = save_entry_with(
        root, p1, "已启用编辑", SourceType::File, r"C:\tmp\1.yaml", "proxies: []\n",
        vec![e1.clone(), e2.clone()], |_, _| Ok(()), |_| Ok(()),
    ).unwrap();
    assert!(changed);
    let (res, changed) = update_entry_with(root, e1, "proxies: []\n", |_| Ok(()));
    assert!(res.is_ok() && changed);
    let (res, refresh_on_err, changed) = delete_entry_outcome_with(
        root, p1, vec![e1.clone(), e2.clone()], |_| Ok(()),
        |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "被占用")),
        |_| Ok(()),
    );
    assert!(res.is_err() && refresh_on_err && changed);
    let outcome = crate::controller::common::source::UpdateAllOutcome { result: Ok("ok".into()), core_changed: true };
    let (res, changed) = combine_update_all_outcome(outcome, &["坏路径".into()]);
    assert!(res.is_err() && changed);
}

#[test]
fn six_config_entry_points_preserve_core_changed_flags() {
    let root = std::env::temp_dir().join(format!("vague_ctrl_cfg_core_changed_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(crate::consts::CONFIGS_DIR)).unwrap();
    let mut key = [0_u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut key);

    let p1 = format!("{}/0000000000000001.yaml", crate::consts::CONFIGS_DIR);
    let p2 = format!("{}/0000000000000002.yaml", crate::consts::CONFIGS_DIR);
    let (mut e1, mut e2) = (entry(&p1, 0), entry(&p2, 1));
    e1.enabled = true;
    e2.enabled = true;

    crate::app::crypto::with_test_key(key, || assert_entry_points_preserve_flags(&root, &p1, &e1, &e2));
    let _ = std::fs::remove_dir_all(&root);
}
