use super::*;
use crate::clash::api;

fn map_ports(mixed_port: u16, http_port: u16) -> ProxyPorts {
    let port = if mixed_port != 0 {
        Some(mixed_port)
    } else {
        (http_port != 0).then_some(http_port)
    };
    ProxyPorts { http: port }
}

fn proxy_endpoint_from_configs(configs: &api::Configs) -> Result<ProxyEndpoint, String> {
    let host = configs.bind_address.trim();
    if host.is_empty() {
        return Err("Clash API 未返回代理地址".to_string());
    }
    Ok(ProxyEndpoint {
        host: host.to_string(),
        ports: map_ports(configs.mixed_port, configs.port),
    })
}

fn sample_snapshot(system_enabled: bool, tun_enabled: bool) -> DataPlaneSnapshot {
    let exe = absolute_utf8_path(&std::env::current_exe().unwrap()).unwrap();
    DataPlaneSnapshot {
        system_proxy: ProxyListenerSnapshot {
            enabled: system_enabled,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            port: 7890,
        },
        tun: TunRuntimeSnapshot {
            enabled: tun_enabled,
            device: "vague".to_owned(),
            mtu: 1500,
            exclude_addresses: Vec::new(),
        },
        ss_proxy: SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "pwd".to_owned(),
            user_psks: std::collections::BTreeMap::from([("GLOBAL".to_owned(), "psk".to_owned())]),
        },
        clash_executable: exe,
        routing_mode: RoutingMode::Rule,
        block_quic_proxy: true,
        probe_group_name: None,
    }
}

#[test]
fn four_proxy_modes_keep_helper_resident_and_only_tun_requires_elevation() {
    let cases = [
        (false, false, false, true),
        (true, false, false, true),
        (false, true, true, false),
        (true, true, true, false),
    ];
    for (system, tun, elevated, restart_ordinary) in cases {
        let modes = ProxyModes { system, tun };
        assert_eq!(modes.needs_elevation(), elevated);
        assert_eq!(should_restart_ordinary_module(modes), restart_ordinary);
    }
}

#[test]
fn module_failure_and_proxy_entry_failure_have_separate_recovery_paths() {
    assert!(matches!(
        NetworkModuleSessionOperationError::from_ipc(
            "应用快照",
            IpcError::RemoteError(helper::ErrorCode::InitializationFailed)
        ),
        NetworkModuleSessionOperationError::DataPlaneFailed(_)
    ));
    assert!(matches!(
        NetworkModuleSessionOperationError::from_ipc(
            "应用快照",
            IpcError::RemoteError(helper::ErrorCode::ProxyListenerFailed)
        ),
        NetworkModuleSessionOperationError::ProxyListenerFailed(_)
    ));
    let port_conflict = NetworkModuleSessionOperationError::from_ipc_with_port(
        "应用快照",
        IpcError::RemoteError(helper::ErrorCode::ProxyPortInUse),
        7890,
    );
    assert!(matches!(
        port_conflict,
        NetworkModuleSessionOperationError::ProxyListenerFailed(_)
    ));
    assert_eq!(
        port_conflict.message(),
        "系统代理端口 7890 已被占用，请修改代理端口后再试"
    );
}

#[test]
fn shutdown_outcome_warnings_do_not_claim_resource_cleanup() {
    assert_eq!(
        shutdown_outcome_warning(ShutdownOutcome::Complete {
            reported_error: None
        }),
        None
    );
    assert!(
        shutdown_outcome_warning(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: None
        })
        .is_some()
    );
    assert!(
        shutdown_outcome_warning(ShutdownOutcome::Complete {
            reported_error: Some(crate::helper::ErrorCode::ShutdownFailed)
        })
        .is_some()
    );
}

#[test]
fn only_current_session_eof_confirms_b_disconnect() {
    assert!(matches!(
        NetworkModuleSessionOperationError::from_ipc("操作失败", IpcError::PeerDisconnected),
        NetworkModuleSessionOperationError::CurrentSessionDisconnected
    ));
    assert!(matches!(
        NetworkModuleSessionOperationError::from_ipc("操作失败", IpcError::DeadlineExceeded),
        NetworkModuleSessionOperationError::Failed(_)
    ));
}

#[test]
fn ambiguous_elevation_failures_do_not_allow_a_second_b_start() {
    assert!(!launch_error_confirms_no_network_module(
        helper::LaunchError::WaitFailed
    ));
    assert!(!launch_error_confirms_no_network_module(
        helper::LaunchError::WorkerFailed
    ));
    assert!(launch_error_confirms_no_network_module(
        helper::LaunchError::UserCancelled
    ));
    assert!(launch_error_confirms_no_network_module(
        helper::LaunchError::TaskFailed(Some(1))
    ));
}

#[test]
fn system_toggle_targets_the_inverse_of_persisted_intent() {
    assert!(system_proxy_toggle_target(false));
    assert!(!system_proxy_toggle_target(true));
}

#[test]
fn port_mapping_and_proxy_endpoint_follow_priority_and_validation() {
    assert_eq!(map_ports(7890, 7891), ProxyPorts { http: Some(7890) });
    assert_eq!(map_ports(0, 7891), ProxyPorts { http: Some(7891) });
    assert_eq!(map_ports(0, 0), ProxyPorts { http: None });

    let api_configs = |bind_address: &str| -> api::Configs {
        serde_json::from_value(serde_json::json!({
            "bind-address": bind_address,
            "port": 7890,
            "mixed-port": 0,
            "socks-port": 0
        }))
        .unwrap()
    };
    let endpoint = proxy_endpoint_from_configs(&api_configs("192.168.1.20")).unwrap();
    assert_eq!(endpoint.host, "192.168.1.20");
    assert_eq!(endpoint.ports.http, Some(7890));
    assert!(proxy_endpoint_from_configs(&api_configs(" ")).is_err());

    let settings = ProxySettings {
        allow_lan: true,
        bind_address: "*".to_string(),
        port: 8765,
        ..ProxySettings::default()
    };
    let from_settings = proxy_endpoint_from_settings(&settings).unwrap();
    assert_eq!(from_settings.host, "127.0.0.1");
    assert_eq!(from_settings.ports.http, Some(8765));

    let make_endpoint = |ports| ProxyEndpoint {
        host: "192.168.1.20".to_string(),
        ports,
    };
    assert_eq!(
        proxy_address(&make_endpoint(map_ports(7890, 7891))),
        Some("http://192.168.1.20:7890".to_string())
    );
    assert_eq!(
        proxy_address(&make_endpoint(map_ports(0, 7891))),
        Some("http://192.168.1.20:7891".to_string())
    );
    assert_eq!(proxy_address(&make_endpoint(map_ports(0, 0))), None);
}

#[test]
fn formats_proxy_env_commands_for_all_terminals() {
    for (terminal, prefix) in [
        (Terminal::PowerShell, "$env:"),
        (Terminal::Cmd, "set "),
        (Terminal::Bash, "export "),
    ] {
        let s = proxy_env_command(terminal, "192.168.1.20", Some(7890));
        if terminal == Terminal::PowerShell {
            assert!(s.contains(r#"$env:HTTP_PROXY="http://192.168.1.20:7890""#));
            assert!(s.contains(r#"$env:HTTPS_PROXY="http://192.168.1.20:7890""#));
        } else {
            assert!(s.contains(&format!("{prefix}HTTP_PROXY=http://192.168.1.20:7890")));
            assert!(s.contains(&format!("{prefix}HTTPS_PROXY=http://192.168.1.20:7890")));
        }
        assert!(!s.contains("ALL_PROXY"));
        assert!(proxy_env_command(terminal, "host", None).is_empty());
    }
}

#[test]
fn elevated_unexpected_exit_policy_closes_system_proxy_only_when_active_or_configured() {
    assert!(!should_close_system_proxy_on_elevated_exit(
        ProxyModes { system: false, tun: true }, false, false
    ));
    assert!(should_close_system_proxy_on_elevated_exit(
        ProxyModes { system: true, tun: true }, false, false
    ));
    assert!(should_close_system_proxy_on_elevated_exit(
        ProxyModes { system: false, tun: true }, true, false
    ));
    assert!(should_close_system_proxy_on_elevated_exit(
        ProxyModes { system: false, tun: true }, false, true
    ));
}

#[test]
fn unexpected_exit_ignores_stale_sessions_and_app_exiting() {
    assert!(should_handle_unexpected_exit(false, Some(7), 7));
    assert!(!should_handle_unexpected_exit(true, Some(7), 7));
    assert!(!should_handle_unexpected_exit(false, Some(8), 7));
    assert!(!should_handle_unexpected_exit(false, None, 7));
}

#[test]
fn ordinary_restart_policy_allows_standby_and_caps_backoff_attempts() {
    assert!(should_restart_ordinary_module(ProxyModes { system: true, tun: false }));
    assert!(should_restart_ordinary_module(ProxyModes { system: false, tun: false }));
    assert!(!should_restart_ordinary_module(ProxyModes { system: true, tun: true }));
    assert!(!should_restart_ordinary_module(ProxyModes { system: false, tun: true }));

    assert_eq!(next_ordinary_restart_delay(0), Some(Duration::ZERO));
    assert_eq!(next_ordinary_restart_delay(1), Some(Duration::from_millis(200)));
    assert_eq!(next_ordinary_restart_delay(2), Some(Duration::from_millis(500)));
    assert_eq!(next_ordinary_restart_delay(3), Some(Duration::from_secs(1)));
    assert_eq!(next_ordinary_restart_delay(4), Some(Duration::from_secs(2)));
    assert_eq!(next_ordinary_restart_delay(5), None);
}

#[test]
fn data_plane_snapshot_and_active_http_proxy_addr_lifecycle() {
    set_active_http_proxy_addr(Some("127.0.0.1:7890".parse().unwrap()));
    assert_eq!(active_http_proxy_addr(), Some("127.0.0.1:7890".parse().unwrap()));
    publish_actual_system_proxy(false);
    assert_eq!(active_http_proxy_addr(), None);

    assert_eq!(resolve_active_proxy_socket_addr("127.0.0.1", 7890), Some("127.0.0.1:7890".parse().unwrap()));
    assert_eq!(resolve_active_proxy_socket_addr("::1", 7890), Some("[::1]:7890".parse().unwrap()));
    assert_eq!(resolve_active_proxy_socket_addr("localhost", 8080), Some("127.0.0.1:8080".parse().unwrap()));

    let snap = sample_snapshot(true, false);
    let json = serde_json::to_value(&snap).unwrap();
    assert!(json.get("application_executable").is_none());
}

#[test]
fn standby_expected_ready_state_and_reload_rules_conditions_match_spec() {
    let mut snap = sample_snapshot(false, false);
    assert_eq!(expected_ready_state(&snap), DataPlaneState::Stopped);
    snap.system_proxy.enabled = true;
    assert_eq!(expected_ready_state(&snap), DataPlaneState::Running);
    snap.system_proxy.enabled = false;
    snap.tun.enabled = true;
    assert_eq!(expected_ready_state(&snap), DataPlaneState::Running);

    assert!(!should_reload_rules_on_snapshot(None, Some(1), None, (1, 1)));
    assert!(!should_reload_rules_on_snapshot(Some(1), Some(2), Some((1, 1)), (1, 2)));
    assert!(!should_reload_rules_on_snapshot(Some(1), Some(1), Some((1, 2)), (1, 2)));
    assert!(should_reload_rules_on_snapshot(Some(1), Some(1), Some((1, 1)), (1, 2)));
}
