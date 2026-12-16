use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::app::config::{AppConfig, ConfigEntry};
use crate::consts::{CONFIGS_DIR, FIXED_YAML_PATH, RUNTIME_DIR};

use super::merge_config;
use super::types::{ControlledListener, ControllerEndpoint, RuntimeCandidate, SensitiveString};

pub(super) const ASSETS_DIR: &str = "resources";

impl RuntimeCandidate {
    pub(crate) fn test_fixture(
        listener: Arc<ControlledListener>,
        controller: Arc<ControllerEndpoint>,
    ) -> Self {
        Self {
            runtime_dir: PathBuf::from("."),
            rule_yaml_path: PathBuf::new(),
            rule_yaml: Arc::from("rules: []\n"),
            yaml: Arc::from("mode: rule\nlog-level: info\nallow-lan: false\n"),
            bootstrap_yaml: Arc::from("mode: rule\nlog-level: info\nallow-lan: false\n"),
            listener,
            controller,
            expected_mode: Arc::from("rule"),
            expected_log_level: Arc::from("info"),
            expected_ipv6: false,
            probe_group_name: None,
            probe_group_members: Arc::from([]),
        }
    }
}

// 创建独立临时目录，避免测试污染真实运行目录。
pub(super) fn tmp_root(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "vague_merge_test_{}_{}_{}",
        name,
        std::process::id(),
        name.len()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("创建测试目录失败");
    directory
}

pub(super) fn setup_root_dirs(name: &str, fixed_yaml: &str) -> PathBuf {
    let root = tmp_root(name);
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(RUNTIME_DIR)).unwrap();
    fs::create_dir_all(root.join(CONFIGS_DIR)).unwrap();
    fs::write(root.join(FIXED_YAML_PATH), fixed_yaml).unwrap();
    root
}

pub(super) fn enabled_entry(path: String, sort: i64) -> ConfigEntry {
    ConfigEntry {
        enabled: true,
        sort,
        path,
        ..ConfigEntry::default()
    }
}

pub(super) fn build_candidate(root: &Path, cfg: &AppConfig, port: u16) -> RuntimeCandidate {
    let listener = ControlledListener::new(
        "vague-managed".into(),
        SocketAddr::from(([127, 0, 0, 1], port)),
        SensitiveString::new(STANDARD.encode([3_u8; 16])).unwrap(),
    )
    .unwrap();
    let controller = ControllerEndpoint::new(
        SocketAddr::from(([127, 0, 0, 1], port + 1)),
        SensitiveString::new(STANDARD.encode([4_u8; 32])).unwrap(),
    )
    .unwrap();
    merge_config(root, cfg, listener, controller).unwrap()
}
