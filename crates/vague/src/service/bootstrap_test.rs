use std::path::PathBuf;

use super::*;

fn tmp_root(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("vague_service_bootstrap_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap_or_else(|e| panic!("创建测试目录失败: {e}"));
    directory
}

#[test]
fn seed_runtime_resources_only_copies_country_mmdb_and_writes_fixed_yaml() {
    let root = tmp_root("geo_data");
    fs::create_dir_all(root.join(CLASH_DIR)).unwrap();
    fs::create_dir_all(root.join(CLASH_DATA_DIR)).unwrap();

    fs::write(root.join(CLASH_DIR).join("country.mmdb"), "source-country.mmdb").unwrap();
    fs::write(root.join(CLASH_DIR).join("geoip.dat"), "ignored-geoip.dat").unwrap();

    seed_runtime_resources(&root, &root);

    assert_eq!(
        fs::read_to_string(root.join(CLASH_DATA_DIR).join("country.mmdb")).ok(),
        Some("source-country.mmdb".to_string())
    );
    assert!(!root.join(CLASH_DATA_DIR).join("geoip.dat").exists());
    assert_eq!(
        fs::read_to_string(root.join(FIXED_YAML_PATH)).ok(),
        Some(FIXED_YAML.to_string())
    );

    // 已存在的文件不应被覆盖。
    fs::write(root.join(CLASH_DATA_DIR).join("country.mmdb"), "existing").unwrap();
    fs::write(root.join(FIXED_YAML_PATH), "custom: true\n").unwrap();
    seed_runtime_resources(&root, &root);
    assert_eq!(
        fs::read_to_string(root.join(CLASH_DATA_DIR).join("country.mmdb")).ok(),
        Some("existing".to_string())
    );
    assert_eq!(
        fs::read_to_string(root.join(FIXED_YAML_PATH)).ok(),
        Some("custom: true\n".to_string())
    );
    let _ = fs::remove_dir_all(&root);
}
