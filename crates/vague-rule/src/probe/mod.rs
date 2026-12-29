pub mod config;
pub mod persist;

pub use config::{
    AUTO_SKIP_TTL_MIN_DAYS, CONNECT_TIMEOUT_MAX_SECONDS, CONNECT_TIMEOUT_MIN_SECONDS,
    DEFAULT_PROBE_SKIP_LIST, LOW_SPEED_DIRECT_KB_MIN, LOW_SPEED_RATIO_MAX, LOW_SPEED_RATIO_MIN,
    LOW_SPEED_WINDOW_MIN_SECONDS, LowSpeedConfig, ProbeConfig, default_skip_list,
    load_probe_config, normalize_and_validate_skip_list, normalize_probe_config,
    normalize_skip_list, parse_skip_rule, validate_probe_config, validate_probe_limits,
    validate_skip_list,
};
pub use persist::{
    DEFAULT_PROBE_PROVIDER_NAME, PROBE_PROVIDER_REL_PATH, has_valid_probe_rules,
    has_valid_probe_rules_with_warnings, load_valid_probe_rules,
    load_valid_probe_rules_with_warnings, pick_unique_provider_name,
};

pub(crate) fn is_valid_domain_payload(domain: &str) -> bool {
    !domain.contains(',')
        && !domain.chars().any(char::is_whitespace)
        && !domain.trim().trim_end_matches('.').is_empty()
}

pub(crate) fn is_valid_geosite_code(code: &str) -> bool {
    !code.contains(',') && !code.chars().any(char::is_whitespace)
}

pub(super) fn format_normalized_domain_rule(kind: &str, domain: &str) -> Option<String> {
    if !is_valid_domain_payload(domain) {
        return None;
    }
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    Some(format!("{kind},{norm}"))
}

/// 将 `DOMAIN`/`DOMAIN-SUFFIX` 归一化为大写类型 + 小写去尾点域名，其余规则将类型部分大写化。
pub(crate) fn format_normalized_domain_or_uppercase(
    trimmed: &str,
    expr: &crate::parser::ParsedExpr,
) -> String {
    match expr {
        crate::parser::ParsedExpr::Domain(domain) => {
            format_normalized_domain_rule("DOMAIN", domain).unwrap_or_else(|| trimmed.to_owned())
        }
        crate::parser::ParsedExpr::DomainSuffix(domain) => {
            format_normalized_domain_rule("DOMAIN-SUFFIX", domain)
                .unwrap_or_else(|| trimmed.to_owned())
        }
        _ => match trimmed.split_once(',') {
            Some((raw_type, rest)) => {
                format!("{},{}", raw_type.trim().to_ascii_uppercase(), rest.trim())
            }
            None => trimmed.to_owned(),
        },
    }
}

pub(super) fn format_ip_cidr_rule(kind: &str, net: ipnet::IpNet, no_resolve: bool) -> String {
    if no_resolve {
        format!("{kind},{net},no-resolve")
    } else {
        format!("{kind},{net}")
    }
}

#[cfg(test)]
#[path = "probe_test.rs"]
mod tests;
