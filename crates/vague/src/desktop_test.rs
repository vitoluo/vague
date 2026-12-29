use super::{UwpApp, resolve_uwp_display_name, sort_uwp_apps, system_proxy_port};

#[test]
fn rejects_enabled_system_proxy_without_valid_http_port() {
    for http_port in [None, Some(0)] {
        let error = system_proxy_port(http_port, true).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[test]
fn keeps_http_port_when_enabling_proxy() {
    assert_eq!(system_proxy_port(Some(7890), true).unwrap(), 7890);
}

#[test]
fn disabled_system_proxy_accepts_missing_http_port() {
    assert_eq!(system_proxy_port(None, false).unwrap(), 0);
    assert_eq!(system_proxy_port(Some(0), false).unwrap(), 0);
}

#[test]
fn uwp_apps_sort_by_ascii_lowercase_then_original_name_then_family_name() {
    let mut apps = vec![
        UwpApp {
            name: "Beta".to_owned(),
            package_family_name: "z.family".to_owned(),
            enabled: false,
        },
        UwpApp {
            name: "zeta".to_owned(),
            package_family_name: "z.family".to_owned(),
            enabled: false,
        },
        UwpApp {
            name: "Kelvin".to_owned(),
            package_family_name: "k.family".to_owned(),
            enabled: false,
        },
        UwpApp {
            name: "beta".to_owned(),
            package_family_name: "b.family".to_owned(),
            enabled: false,
        },
        UwpApp {
            name: "Beta".to_owned(),
            package_family_name: "a.family".to_owned(),
            enabled: false,
        },
    ];

    sort_uwp_apps(&mut apps);

    assert_eq!(
        apps.iter()
            .map(|app| (app.name.as_str(), app.package_family_name.as_str()))
            .collect::<Vec<_>>(),
        [
            ("Beta", "a.family"),
            ("Beta", "z.family"),
            ("beta", "b.family"),
            ("zeta", "z.family"),
            ("Kelvin", "k.family"),
        ]
    );
}

#[test]
fn resolves_resource_name_with_full_package_name() {
    let mut called_with = None;
    let name = resolve_uwp_display_name(
        Some("ms-resource:AppName"),
        "Package_1.0.0.0_x64__publisher",
        "Package_family",
        |value| {
            called_with = Some(value.to_owned());
            Some("Localized app".to_owned())
        },
    );

    assert_eq!(name, "Localized app");
    assert_eq!(
        called_with.as_deref(),
        Some("@{Package_1.0.0.0_x64__publisher?ms-resource:AppName}")
    );
}

#[test]
fn falls_back_when_resource_package_name_is_missing() {
    let name = resolve_uwp_display_name(Some("ms-resource:AppName"), " ", "Package_family", |_| {
        panic!("缺少包全名时不得解析资源字符串")
    });

    assert_eq!(name, "Package_family");
}

#[test]
fn falls_back_for_missing_or_blank_display_name() {
    for display_name in [None, Some(" ")] {
        let name = resolve_uwp_display_name(display_name, "Package_full", "Package_family", |_| {
            panic!("空显示名不需要解析资源字符串")
        });
        assert_eq!(name, "Package_family");
    }
}

#[test]
fn ordinary_display_name_does_not_resolve_resource_string() {
    let name = resolve_uwp_display_name(
        Some("  Visible name  "),
        "Package_full",
        "Package_family",
        |_| panic!("普通显示名不需要解析资源字符串"),
    );

    assert_eq!(name, "Visible name");
}

#[test]
fn resolves_indirect_display_name_and_falls_back_when_resolution_fails() {
    let resolved = resolve_uwp_display_name(
        Some("@{Package?ms-resource:Name}"),
        "Package_full",
        "Package_family",
        |value| {
            assert_eq!(value, "@{Package?ms-resource:Name}");
            Some("  Localized name  ".to_owned())
        },
    );
    let fallback = resolve_uwp_display_name(
        Some("@{Package?ms-resource:Name}"),
        "Package_full",
        "Package_family",
        |_| None,
    );

    assert_eq!(resolved, "Localized name");
    assert_eq!(fallback, "Package_family");
}

#[test]
fn rejects_unresolved_or_empty_resource_results() {
    for result in [
        Some("   ".to_owned()),
        Some(String::new()),
        Some("@{unresolved}".to_owned()),
        Some("ms-resource:Name".to_owned()),
        None,
    ] {
        let name = resolve_uwp_display_name(
            Some("@{Package?ms-resource:Name}"),
            "Package_full",
            "Package_family",
            |_| result.clone(),
        );
        assert_eq!(name, "Package_family");
    }
}

#[test]
#[cfg(windows)]
fn builds_unique_sorted_apps_with_sid_state() {
    use super::uwp_apps_from_containers;
    use vague_platform::uwp::AppContainer;

    let enabled_sid = vec![1, 2, 3];
    let enabled_sids = [enabled_sid.as_slice()];
    let apps = uwp_apps_from_containers(
        vec![
            AppContainer {
                display_name: Some("ms-resource:AppName".to_owned()),
                package_full_name: "Package_1.0.0.0_x64__publisher".to_owned(),
                package_family_name: "z.family".to_owned(),
                sid: vec![1, 2, 3],
            },
            AppContainer {
                display_name: Some("Duplicate".to_owned()),
                package_full_name: "Duplicate_full".to_owned(),
                package_family_name: "z.family".to_owned(),
                sid: vec![4, 5, 6],
            },
            AppContainer {
                display_name: Some("Alpha".to_owned()),
                package_full_name: "Alpha_full".to_owned(),
                package_family_name: "a.family".to_owned(),
                sid: vec![7, 8, 9],
            },
        ],
        &enabled_sids,
        |value| {
            assert_eq!(
                value,
                "@{Package_1.0.0.0_x64__publisher?ms-resource:AppName}"
            );
            Some("Localized app".to_owned())
        },
    );

    assert_eq!(
        apps.iter()
            .map(|app| (
                app.name.as_str(),
                app.package_family_name.as_str(),
                app.enabled
            ))
            .collect::<Vec<_>>(),
        [
            ("Alpha", "a.family", false),
            ("Localized app", "z.family", true)
        ]
    );
}

#[test]
fn resolves_sibling_executable_path_next_to_current_exe() {
    use std::path::{Path, PathBuf};

    let current = if cfg!(windows) {
        Path::new(r"C:\app\vague.exe")
    } else {
        Path::new("/opt/vague/vague")
    };
    let name = if cfg!(windows) {
        "vague-core.exe"
    } else {
        "vague-core"
    };
    let expected = if cfg!(windows) {
        PathBuf::from(r"C:\app\vague-core.exe")
    } else {
        PathBuf::from("/opt/vague/vague-core")
    };
    assert_eq!(
        super::resolve_sibling_executable_path(current, name).unwrap(),
        expected
    );
}

#[test]
#[cfg(windows)]
fn uwp_exit_codes_map_to_chinese_messages_and_empty_changes_succeed() {
    assert_eq!(super::set_uwp_loopback_batch(&[]), Ok(()));
    assert_eq!(super::format_uwp_helper_exit_code(Some(10)), "UWP 变更参数无效");
    assert_eq!(super::format_uwp_helper_exit_code(Some(11)), "枚举 UWP 应用容器失败");
    assert_eq!(super::format_uwp_helper_exit_code(Some(12)), "未找到目标 UWP 应用包族名");
    assert_eq!(super::format_uwp_helper_exit_code(Some(13)), "读取 UWP 回环豁免配置失败");
    assert_eq!(super::format_uwp_helper_exit_code(Some(14)), "写入 UWP 回环豁免配置失败");
    assert!(super::format_uwp_helper_exit_code(Some(99)).contains("99"));
    assert!(super::format_uwp_helper_exit_code(None).contains("未返回退出码"));
}
