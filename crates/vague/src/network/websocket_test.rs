use super::{Error, build_request};

#[test]
fn websocket_diagnostics_hide_raw_url_and_secret_context() {
    let invalid_url = "ws://user:pass-sentinel@127.0.0.1:bad port/logs?secret=api-secret-sentinel";
    let url_error = build_request(invalid_url, None).expect_err("非法 URL 应失败");
    let url_msg = url_error.to_string();
    assert!(url_msg.contains("构造请求失败"));
    assert!(url_msg.contains("ws://"));
    assert!(!url_msg.contains("pass-sentinel"));
    assert!(!url_msg.contains("api-secret-sentinel"));
    assert!(!format!("{url_error:?}").contains("api-secret-sentinel"));

    let auth_error = build_request("ws://127.0.0.1:20000/logs", Some("Bearer bad\r\nsecret"))
        .expect_err("非法 Authorization 头应失败");
    let auth_msg = auth_error.to_string();
    assert!(matches!(auth_error, Error::Request(_)));
    assert!(auth_msg.contains("Authorization 请求头无效"));
    assert!(!auth_msg.contains("bad\r\nsecret"));
}

#[test]
fn request_contains_handshake_and_authorization_headers() {
    let request = build_request("ws://127.0.0.1:20000/traffic", Some("Bearer secret")).unwrap();

    assert!(
        request
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_KEY)
    );
    assert_eq!(
        request.headers().get(http::header::AUTHORIZATION).unwrap(),
        "Bearer secret"
    );
}

#[test]
fn request_preserves_path_and_query() {
    let request = build_request(
        "ws://127.0.0.1:20000/logs?level=debug&format=structured",
        Some("Bearer secret"),
    )
    .unwrap();

    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/logs?level=debug&format=structured"
    );
}
