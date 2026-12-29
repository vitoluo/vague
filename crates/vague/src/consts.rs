// 全局编译期常量。
pub(crate) const FIXED_YAML_PATH: &str = "data/clash/fixed.yaml";
pub(crate) const CLASH_DIR: &str = "resources/clash";

pub(crate) const DATA_DIR: &str = "data";
pub(crate) const APP_CONFIG_PATH: &str = "data/app.yaml";
pub(crate) const CONFIGS_DIR: &str = "data/configs";
pub(crate) const MASTER_KEY_PATH: &str = "data/.master.key";
pub(crate) const RULE_YAML_PATH: &str = "data/rule.yaml";
pub(crate) const PROBE_YAML_PATH: &str = "data/ruleset/probe.yaml";
pub(crate) const PROBE_CONFIG_PATH: &str = "data/probe-config.yaml";
pub(crate) const PROXY_CONFIG_PATH: &str = "data/proxy-config.yaml";
pub(crate) const CLASH_DATA_DIR: &str = "data/clash";
pub(crate) const GEODATA_DIR: &str = "data/geodata";
pub(crate) const GEO_DATA_FILES: &[&str] = &["country.mmdb"];

pub(crate) const MAX_CONNECTION_HISTORY: usize = 1000;
pub(crate) const MAX_LOG_RECORDS: usize = 1000;

pub(crate) const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub(crate) const TEST_TIMEOUT_MS: u32 = 5000;

pub(crate) const FIXED_YAML: &str = r#"profile:
  store-selected: true
  store-fake-ip: true
unified-delay: true
tcp-concurrent: false
geodata-loader: memconservative
"#;
