use super::{Error, build_request};

#[test]
fn websocket_diagnostics_hide_raw_url_and_secret_context() {
    let error = Error::Request;

    assert!(!error.to_string().contains("api-secret-sentinel"));
    assert!(!format!("{error:?}").contains("api-secret-sentinel"));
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
