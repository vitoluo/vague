use super::*;

#[test]
fn parses_platform_network_module_args_without_role() {
    let token = SessionToken::generate().unwrap();
    let token_text = token.to_argument();
    let win = parse_for(
        [
            OsString::from("--basename"),
            OsString::from("ipc_session_1"),
            OsString::from("--token"),
            OsString::from(token_text.as_str()),
            OsString::from("--ui-user-sid"),
            OsString::from("S-1-5-21-1000-1001-1002-1003"),
            OsString::from("--data-dir"),
            OsString::from(r"C:\vague\data"),
        ],
        TargetPlatform::Windows,
    )
    .unwrap();
    assert_eq!(win.basename().as_str(), "ipc_session_1");
    assert!(win.token().matches(&token));
    assert_eq!(
        win.ui_user_sid().map(WindowsUserSid::as_str),
        Some("S-1-5-21-1000-1001-1002-1003")
    );
    assert_eq!(win.data_dir(), Some(Path::new(r"C:\vague\data")));

    let unix = parse_for(
        [
            OsString::from("--runtime-dir"),
            OsString::from("/tmp/vague"),
            OsString::from("--basename"),
            OsString::from("ipc_session_2"),
            OsString::from("--token"),
            OsString::from(token_text.as_str()),
        ],
        TargetPlatform::Linux,
    )
    .unwrap();
    assert_eq!(unix.runtime_dir(), Some(Path::new("/tmp/vague")));
    assert_eq!(unix.ui_user_sid().map(WindowsUserSid::as_str), None);
}

#[test]
fn rejects_role_unknown_duplicate_and_invalid_token() {
    let token = SessionToken::generate().unwrap();
    let token_text = token.to_argument();
    assert_eq!(
        parse_for(
            [
                OsString::from("--role"),
                OsString::from("network"),
                OsString::from("--basename"),
                OsString::from("ipc_session_1"),
                OsString::from("--token"),
                OsString::from(token_text.as_str()),
                OsString::from("--ui-user-sid"),
                OsString::from("S-1-5-18"),
            ],
            TargetPlatform::Windows,
        )
        .err(),
        Some(SessionArgsError::UnknownArgument)
    );
    assert_eq!(
        parse_for(
            [
                OsString::from("--basename"),
                OsString::from("bad/name"),
                OsString::from("--token"),
                OsString::from(token_text.as_str()),
                OsString::from("--ui-user-sid"),
                OsString::from("S-1-5-18"),
            ],
            TargetPlatform::Windows,
        )
        .err(),
        Some(SessionArgsError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_argument(OsStr::new("short")).err(),
        Some(SessionArgsError::InvalidArgument)
    );
    for bad_sid in ["S-1-5-18)(A;;GA;;;WD", "WD"] {
        assert_eq!(
            WindowsUserSid::new(bad_sid.to_owned()).err(),
            Some(SessionArgsError::InvalidArgument),
            "expected invalid SID: {bad_sid}"
        );
    }
}
