use super::*;

// 创建独立临时目录，避免测试污染真实运行目录。
fn tmp_root(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("vague_app_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("创建测试目录失败");
    directory
}

#[test]
fn copy_missing_geo_data_only_copies_missing_files() {
    let root = tmp_root("geo_data");
    fs::create_dir_all(root.join(CLASH_DIR)).unwrap();
    fs::create_dir_all(root.join(RUNTIME_DIR)).unwrap();

    for &file_name in GEO_DATA_FILES {
        fs::write(
            root.join(CLASH_DIR).join(file_name),
            format!("source-{file_name}"),
        )
        .unwrap();
    }
    fs::write(root.join(RUNTIME_DIR).join("geoip.dat"), "existing").unwrap();

    copy_missing_geo_data(&root, &root);

    assert_eq!(
        fs::read_to_string(root.join(RUNTIME_DIR).join("geoip.dat")).unwrap(),
        "existing"
    );
    for &file_name in GEO_DATA_FILES.iter().skip(1) {
        assert_eq!(
            fs::read_to_string(root.join(RUNTIME_DIR).join(file_name)).unwrap(),
            format!("source-{file_name}")
        );
    }
}
