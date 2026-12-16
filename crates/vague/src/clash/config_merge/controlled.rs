use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngExt;
use serde_json::{Map, Value};
use vague_core::routing::parser::{ParsedRuleConfig, RuleAction, parse_rule_yaml};

use super::super::core::CoreError;
use super::types::{ControlledListener, ControlledUser, ControllerEndpoint, SensitiveString};

fn is_builtin_action_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT")
        || name.eq_ignore_ascii_case("REJECT")
        || name.eq_ignore_ascii_case("REJECT-DROP")
}

fn generate_user_psk(controller_secret: &str) -> Result<SensitiveString, CoreError> {
    let mut bytes = [0_u8; 16];
    for _ in 0..16 {
        rand::rng().fill(&mut bytes);
        let encoded = BASE64_STANDARD.encode(bytes);
        if encoded != controller_secret {
            return SensitiveString::new(encoded);
        }
    }
    Err(CoreError::Serialize)
}

fn collect_named_section<'a>(merged: &'a Value, section: &str) -> Vec<&'a str> {
    let Some(items) = merged.get(section).and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str))
        .map(str::trim)
        .filter(|name| !name.is_empty() && !is_builtin_action_name(name))
        .collect()
}

fn append_rule_proxy_targets(
    parsed_rules: &ParsedRuleConfig,
    defined_proxies: &HashSet<String>,
    targets: &mut Vec<String>,
    seen_targets: &mut HashSet<String>,
) {
    for rule in &parsed_rules.rules {
        let RuleAction::Proxy(raw_target) = &rule.action else {
            continue;
        };
        let target = raw_target.trim();
        if target.is_empty() || is_builtin_action_name(target) || seen_targets.contains(target) {
            continue;
        }
        if defined_proxies.contains(target) {
            seen_targets.insert(target.to_string());
            targets.push(target.to_string());
        } else {
            crate::log::warning(format_args!(
                "规则引用了未在 proxy-groups 或 proxies 中声明的代理目标，已跳过：{target}"
            ));
        }
    }
}

pub(super) fn collect_proxy_targets(
    merged: &Value,
    rule_yaml: &str,
) -> Result<Vec<String>, CoreError> {
    let parsed_rules = parse_rule_yaml(rule_yaml)
        .map_err(|_| CoreError::Parse("解析已过滤规则配置失败".into()))?;

    let mut targets = vec!["GLOBAL".to_string()];
    let mut seen_targets: HashSet<String> = targets.iter().cloned().collect();

    for name in collect_named_section(merged, "proxy-groups") {
        if seen_targets.insert(name.to_string()) {
            targets.push(name.to_string());
        }
    }

    let defined_proxies: HashSet<String> = collect_named_section(merged, "proxies")
        .into_iter()
        .map(str::to_string)
        .collect();

    append_rule_proxy_targets(&parsed_rules, &defined_proxies, &mut targets, &mut seen_targets);
    Ok(targets)
}

fn parse_u_username_index(username: &str) -> Option<usize> {
    username
        .strip_prefix('u')
        .filter(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|rest| rest.parse::<usize>().ok())
}

fn allocate_next_username(
    used_usernames: &mut HashSet<String>,
    next_index: &mut usize,
) -> Result<String, CoreError> {
    loop {
        let candidate = format!("u{}", *next_index);
        *next_index = next_index.checked_add(1).ok_or(CoreError::Serialize)?;
        if used_usernames.insert(candidate.clone()) {
            return Ok(candidate);
        }
    }
}

fn index_previous_users(
    previous: &ControlledListener,
) -> (
    HashMap<String, (String, SensitiveString)>,
    HashSet<String>,
    usize,
) {
    let mut existing = HashMap::with_capacity(previous.users().len());
    let mut used_usernames = HashSet::with_capacity(previous.users().len());
    let mut next_index = 0_usize;
    for user in previous.users() {
        existing.insert(
            user.target().to_owned(),
            (user.username().to_owned(), user.password().clone()),
        );
        used_usernames.insert(user.username().to_owned());
        if let Some(index) = parse_u_username_index(user.username()) {
            next_index = next_index.max(index.saturating_add(1));
        }
    }
    (existing, used_usernames, next_index)
}

pub(super) fn build_controlled_listener(
    previous: ControlledListener,
    targets: &[String],
    controller: &ControllerEndpoint,
) -> Result<ControlledListener, CoreError> {
    let (mut existing, mut used_usernames, mut next_index) = index_previous_users(&previous);
    let controller_secret = controller.secret().expose();
    let mut users = Vec::with_capacity(targets.len());

    for target in targets {
        let (username, password) = if let Some((username, password)) = existing.remove(target) {
            let password = if password.expose() == controller_secret {
                generate_user_psk(controller_secret)?
            } else {
                password
            };
            (username, password)
        } else {
            let username = allocate_next_username(&mut used_usernames, &mut next_index)?;
            let password = generate_user_psk(controller_secret)?;
            (username, password)
        };
        users.push(ControlledUser::new(target.clone(), username, password)?);
    }

    ControlledListener::with_users(
        previous.name().to_owned(),
        previous.endpoint(),
        previous.password().clone(),
        users,
    )
}

pub(super) fn managed_listener_value(listener: &ControlledListener) -> Value {
    let mut users = Map::with_capacity(listener.users().len());
    for user in listener.users() {
        users.insert(
            user.username().to_owned(),
            Value::String(user.password().expose().to_owned()),
        );
    }
    serde_json::json!({
        "name": listener.name(),
        "type": "shadowsocks",
        "listen": listener.endpoint().ip().to_string(),
        "port": listener.endpoint().port(),
        "cipher": "2022-blake3-aes-128-gcm",
        "password": listener.password().expose(),
        "udp": true,
        "users": Value::Object(users),
    })
}

pub(super) fn managed_rules_value(listener: &ControlledListener) -> Value {
    let mut rules = Vec::with_capacity(listener.users().len() + 1);
    for user in listener.users() {
        rules.push(Value::String(format!(
            "IN-USER,{},{}",
            user.username(),
            user.target()
        )));
    }
    rules.push(Value::String("MATCH,REJECT".to_owned()));
    Value::Array(rules)
}

pub(super) fn managed_dns_value() -> Value {
    serde_json::json!({
        "enable": true,
        "nameserver": ["119.29.29.29"],
        "proxy-server-nameserver": ["tls://dot.pub"],
    })
}
