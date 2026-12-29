use super::*;
use std::ffi::OsString;

use crate::args::{ElevationTask, parse_from};

fn build_uwp_task_args(payload: &str) -> UwpTaskArgs {
    let parsed = parse_from([
        OsString::from("--task"),
        OsString::from("uwp"),
        OsString::from("--payload"),
        OsString::from(payload),
    ])
    .unwrap();
    let ElevationTask::Uwp(args) = parsed else {
        panic!("expected Uwp");
    };
    args
}

#[test]
fn apply_changes_updates_and_deduplicates_loopback_sids() {
    let containers = vec![
        AppContainer {
            package_family_name: "Pkg.A".to_string(),
            package_full_name: "Pkg.A_1.0.0.0_x64__pub".to_string(),
            display_name: Some("App A".to_string()),
            sid: vec![1, 2, 3],
        },
        AppContainer {
            package_family_name: "Pkg.B".to_string(),
            package_full_name: "Pkg.B_1.0.0.0_x64__pub".to_string(),
            display_name: Some("App B".to_string()),
            sid: vec![4, 5, 6],
        },
    ];
    let current = vec![
        LoopbackSid {
            sid: vec![1, 2, 3],
            attributes: 7,
        },
        LoopbackSid {
            sid: vec![1, 2, 3],
            attributes: 9,
        },
    ];
    let next = apply_changes(
        &current,
        &containers,
        &[("Pkg.A".to_string(), false), ("Pkg.B".to_string(), true)],
    )
    .unwrap();
    assert_eq!(
        next,
        vec![LoopbackSid {
            sid: vec![4, 5, 6],
            attributes: 0,
        }]
    );

    let empty_err = apply_changes(&current, &containers, &[("  ".to_string(), true)]).unwrap_err();
    assert_eq!(empty_err.code, UWP_EXIT_PAYLOAD_INVALID);
}

#[test]
fn run_uwp_helper_task_returns_payload_invalid_exit_code() {
    for (payload, expected_msg) in [
        ("zzzz", "提权 UWP 参数不是有效十六进制"),
        ("abc", "提权 UWP 参数长度无效"),
        ("ffff", "提权 UWP 参数不是有效 UTF-8"),
    ] {
        let args = build_uwp_task_args(payload);
        let err = run_uwp_helper_task(&args).unwrap_err();
        assert_eq!(err.code, UWP_EXIT_PAYLOAD_INVALID);
        assert_eq!(err.message, expected_msg);
    }
}
