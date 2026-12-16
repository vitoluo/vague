use crate::app::config::{ConfigEntry, SourceType};

mod mutation_test;
mod order_test;
mod probe_test;

pub(super) fn entry(path: &str, sort: i64) -> ConfigEntry {
    ConfigEntry {
        name: String::new(),
        enabled: false,
        source_type: SourceType::File,
        source_uri: format!("{path}.yaml"),
        sort,
        path: path.to_string(),
    }
}
