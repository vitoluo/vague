#![forbid(unsafe_code)]

pub mod geosite;
pub mod parser;
pub mod probe;
pub mod proxy_config;
pub mod ruleset;

pub use geosite::{GeoSiteAttrFilter, GeoSiteQuery};
pub use parser::{
    ParsedExpr, ParsedRule, ParsedRuleConfig, ParsedRuleProvider, RawProviderFields, RuleAction,
    RuleProviderType, RuleSetBehavior, RuleSetFormat, find_matching_paren,
    parse_classical_rule_line, parse_classical_rule_line_with_warnings, parse_rule_yaml,
    parse_rule_yaml_with_warnings, parse_single_provider_fields, split_top_level_sub_rules,
};
pub use probe::{
    DEFAULT_PROBE_PROVIDER_NAME, LowSpeedConfig, PROBE_PROVIDER_REL_PATH, ProbeConfig,
    default_skip_list, has_valid_probe_rules, has_valid_probe_rules_with_warnings,
    load_probe_config, load_valid_probe_rules, load_valid_probe_rules_with_warnings,
    normalize_and_validate_skip_list, normalize_probe_config, normalize_skip_list, parse_skip_rule,
    pick_unique_provider_name, validate_probe_config, validate_skip_list,
};
pub use proxy_config::{
    DEFAULT_CLASH_ECH_DNS, DEFAULT_DNS_PORT, DEFAULT_DNS_SERVER, DEFAULT_FAKE_IPV4_POOL,
    DEFAULT_FAKE_IPV6_POOL, DEFAULT_GEODATA_UPDATE_INTERVAL_DAYS, DEFAULT_GEOIP_URL,
    DEFAULT_GEOSITE_URL, DEFAULT_POLLUTED_DNS_SERVER, DEFAULT_PROXY_BYPASS_LIST,
    DEFAULT_TUN_EXCLUDE_ADDRESS, DNS_RECOMMENDED_MAX_SERVERS, DnsConfig, FakeIpPools,
    GEODATA_MAX_UPDATE_INTERVAL_DAYS, GeoDataConfig, OutboundPriority, ProxyConfig,
    ProxyListenerConfig, ProxySettings, RoutingMode, TUN_MTU_MAX, TUN_MTU_MIN, TunConfig,
    default_clash_ech_dns, default_direct_domains, default_dns_servers, default_exclude_address,
    default_polluted_dns_servers, default_proxy_bypass_list, has_too_many_dns_servers,
    load_proxy_config, normalize_clash_ech_dns_list, normalize_dns_config,
    normalize_dns_domain_list, normalize_dns_server_list, normalize_geodata_config,
    normalize_proxy_config, parse_bind_address, parse_clash_ech_dns, parse_dns_domain_rule,
    parse_dns_server_addr, parse_dns_server_socket_addr, parse_fake_ipv4_pool,
    parse_fake_ipv6_pool, parse_ip_cidr, system_proxy_host, validate_dns_config,
    validate_geodata_config, validate_geodata_url, validate_proxy_config, validate_proxy_port,
    validate_tun_fake_ip_pools,
};
pub use ruleset::{
    ParsedRuleSet, load_local_ruleset, load_local_ruleset_with_warnings, normalize_lexical_path,
    parse_ruleset_bytes, parse_ruleset_bytes_with_warnings, parse_yaml_payload_lines,
    parse_yaml_payload_lines_with_warnings, read_local_ruleset, read_local_ruleset_with_warnings,
    resolve_provider_path, strip_utf8_bom,
};
