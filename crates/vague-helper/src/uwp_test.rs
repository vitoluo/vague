use super::{
    AppContainer, LoopbackSid, apply_changes, cleanup_result, decode_argument, deserialize_changes,
    encode_argument, map_elevation_error, new_result_path, read_result, result_temp_path,
    serialize_changes, set_batch_impl, set_uwp_loopback_batch, write_result,
};

#[test]
fn formats_uwp_elevation_errors() {
    assert_eq!(
        map_elevation_error(crate::LaunchError::UserCancelled),
        "用户取消了 UWP 管理员权限请求"
    );
    assert_eq!(
        map_elevation_error(crate::LaunchError::AuthorizationFailed),
        "请求 UWP 管理员权限失败：管理员授权失败"
    );
}

#[test]
fn deduplicates_sid_entries_and_preserves_unknown_entries() {
    let target = LoopbackSid {
        sid: vec![1, 2, 3],
        attributes: 9,
    };
    let unknown = LoopbackSid {
        sid: vec![4, 5, 6],
        attributes: 7,
    };
    let app = AppContainer {
        display_name: None,
        package_full_name: "Known_1.0.0.0_x64__abc".to_string(),
        package_family_name: "Known_abc".to_string(),
        sid: target.sid.clone(),
    };
    let enabled = apply_changes(
        &[unknown.clone(), target.clone(), unknown.clone()],
        std::slice::from_ref(&app),
        &[("Known_abc".to_string(), true)],
    )
    .unwrap();
    assert_eq!(enabled, vec![unknown.clone(), target]);
    let disabled = apply_changes(&enabled, &[app], &[("Known_abc".to_string(), false)]).unwrap();
    assert_eq!(disabled, vec![unknown]);
}

#[test]
fn rejects_empty_and_unknown_package_family_names() {
    let error = apply_changes(&[], &[], &[("  ".to_string(), true)]).unwrap_err();
    assert!(error.contains("不能为空"));
    let error = apply_changes(&[], &[], &[("Missing_abc".to_string(), true)]).unwrap_err();
    assert!(error.contains("Missing_abc"));
}

#[test]
fn trims_package_names_and_preserves_attributes_when_disabled_then_enabled() {
    let target = LoopbackSid {
        sid: vec![1, 2, 3],
        attributes: 9,
    };
    let app = AppContainer {
        display_name: None,
        package_full_name: "Known_1.0.0.0_x64__abc".to_string(),
        package_family_name: "Known_abc".to_string(),
        sid: target.sid.clone(),
    };

    let result = apply_changes(
        std::slice::from_ref(&target),
        &[app],
        &[
            (" Known_abc ".to_string(), false),
            ("Known_abc".to_string(), true),
        ],
    )
    .unwrap();

    assert_eq!(result, vec![target]);
}

#[test]
fn empty_batch_does_not_require_a_system_snapshot() {
    assert_eq!(set_batch_impl(&[]), Ok(()));
    assert_eq!(set_uwp_loopback_batch(&[]), Ok(()));
}

#[test]
fn encodes_payload_as_hex_and_round_trips_utf8() {
    let changes = vec![
        ("应用_abc".to_string(), true),
        ("Beta_def".to_string(), false),
    ];
    let payload = serialize_changes(&changes).unwrap();
    assert_eq!(payload, r#"[["应用_abc",true],["Beta_def",false]]"#);
    let encoded = encode_argument(&payload);
    let decoded = decode_argument(&encoded).unwrap();
    assert_eq!(deserialize_changes(&decoded).unwrap(), changes);
    assert!(decode_argument("0x").is_err());
}

#[test]
fn writes_result_atomically_and_cleans_both_paths() {
    let path = new_result_path().unwrap();
    write_result(&path, &Ok(())).unwrap();
    assert_eq!(read_result(&path), Ok(()));
    write_result(&path, &Err("拒绝访问".to_string())).unwrap();
    assert_eq!(read_result(&path), Err("拒绝访问".to_string()));
    cleanup_result(&path).unwrap();
    cleanup_result(&path).unwrap();
    assert!(!path.exists());
    let mut temp = path.clone();
    temp.set_extension("tmp");
    assert!(!temp.exists());
}

#[test]
fn empty_helper_error_text_returns_unknown_error() {
    let path = new_result_path().unwrap();
    for value in ["error\n", "error\n\n", "error\n \t\r\n"] {
        std::fs::write(&path, value).unwrap();

        assert_eq!(
            read_result(&path),
            Err("提权 UWP helper 返回未知错误".to_string()),
            "输入：{value:?}"
        );
    }

    cleanup_result(&path).unwrap();
}

#[test]
fn continues_temp_cleanup_after_result_path_removal_fails() {
    let path = new_result_path().unwrap();
    std::fs::create_dir(&path).unwrap();
    let temp = result_temp_path(&path);
    std::fs::write(&temp, "partial").unwrap();

    assert!(cleanup_result(&path).is_err());
    assert!(path.is_dir());
    assert!(!temp.exists());
    std::fs::remove_dir(&path).unwrap();
}
