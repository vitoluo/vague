use serde_json::Value;

use super::super::core::CoreError;
use super::controlled::{managed_dns_value, managed_listener_value, managed_rules_value};
use super::types::{
    ControlledListener, ControllerEndpoint, decode_16byte_base64, validate_listener_base,
    validate_listener_users,
};

pub(super) const FORBIDDEN_FINAL_KEYS: &[&str] = &[
    "authentication",
    "skip-auth-prefixes",
    "interface-name",
    "rule-providers",
    "tun",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "bind-address",
    "ss-config",
    "vmess-config",
    "tuic-server",
    "tunnels",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-routing-mark",
    "external-ui",
    "external-ui-url",
    "external-ui-name",
];

pub(super) fn validate_seed_credentials(
    listener: &ControlledListener,
    controller: &ControllerEndpoint,
) -> Result<(), CoreError> {
    validate_listener_base(listener.name(), listener.endpoint(), listener.password())?;
    decode_16byte_base64(listener.password().expose())?;
    if listener.endpoint().port() == controller.address().port()
        || listener.password().expose() == controller.secret().expose()
    {
        return Err(CoreError::Serialize);
    }
    Ok(())
}

fn validate_managed_credentials(
    listener: &ControlledListener,
    controller: &ControllerEndpoint,
) -> Result<(), CoreError> {
    validate_seed_credentials(listener, controller)?;
    validate_listener_users(listener.users())?;
    let controller_secret = controller.secret().expose();
    for user in listener.users() {
        decode_16byte_base64(user.password().expose())?;
        if user.password().expose() == controller_secret {
            return Err(CoreError::Serialize);
        }
    }
    Ok(())
}

pub(super) fn validate_final_config(
    value: &Value,
    listener: &ControlledListener,
    controller: &ControllerEndpoint,
) -> Result<(), CoreError> {
    validate_managed_credentials(listener, controller)?;
    let Some(map) = value.as_object() else {
        return Err(CoreError::Serialize);
    };
    if FORBIDDEN_FINAL_KEYS.iter().any(|key| map.contains_key(*key)) {
        return Err(CoreError::Serialize);
    }
    let listeners = map
        .get("listeners")
        .and_then(Value::as_array)
        .ok_or(CoreError::Serialize)?;
    if listeners.as_slice() != [managed_listener_value(listener)]
        || map.get("rules") != Some(&managed_rules_value(listener))
        || map.get("dns") != Some(&managed_dns_value())
        || map.get("external-controller").and_then(Value::as_str)
            != Some(controller.address().to_string().as_str())
        || map.get("secret").and_then(Value::as_str) != Some(controller.secret().expose())
    {
        return Err(CoreError::Serialize);
    }
    if map.get("mode").and_then(Value::as_str) != Some("rule")
        || map.get("geodata-mode").and_then(Value::as_bool) != Some(true)
        || map.get("geo-auto-update").and_then(Value::as_bool) != Some(true)
        || map.get("allow-lan").and_then(Value::as_bool) != Some(false)
    {
        return Err(CoreError::Serialize);
    }
    Ok(())
}

#[cfg(test)]
#[path = "validate_test.rs"]
mod tests;
