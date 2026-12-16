use std::net::SocketAddr;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header::{self, HeaderName, HeaderValue}};
use http_body_util::Empty;

use super::super::pool::server_name;
use super::super::test_support::incoming_request;
use super::*;

#[test]
fn parses_forward_http_https_and_normalizes_uri_and_ipv6_target() {
    let mut http_req = incoming_request(Method::GET, "http://Example.test:8080/a?q=1", "example.test:8080");
    let RequestKind::Forward(parsed) = parse_request(&mut http_req).unwrap() else {
        panic!("普通HTTP请求被误分类为CONNECT");
    };
    assert_eq!(parsed.scheme, Scheme::Http);
    assert_eq!(http_req.uri(), "/a?q=1");
    assert_eq!(parsed.target, OutboundTarget::domain("Example.test", 8080).unwrap());

    let mut https_req = incoming_request(Method::GET, "https://127.0.0.1/path", "127.0.0.1");
    let RequestKind::Forward(parsed_https) = parse_request(&mut https_req).unwrap() else {
        panic!("普通HTTPS请求被误分类为CONNECT");
    };
    assert_eq!(parsed_https.scheme, Scheme::Https);
    assert_eq!(parsed_https.target, OutboundTarget::Ip(SocketAddr::from(([127, 0, 0, 1], 443))));

    let mut root_query = incoming_request(Method::GET, "http://example.test?q=1", "example.test");
    parse_request(&mut root_query).unwrap();
    assert_eq!(root_query.uri(), "/?q=1");

    let mut ipv6_req = incoming_request(Method::GET, "https://[2001:db8::1]/path", "[2001:0db8:0:0:0:0:0:1]");
    let RequestKind::Forward(parsed_v6) = parse_request(&mut ipv6_req).unwrap() else {
        panic!("IPv6 HTTPS请求被误分类为CONNECT");
    };
    assert_eq!(canonical_host(parsed_v6.authority.host()), "2001:db8::1");
    assert!(matches!(server_name(parsed_v6.authority.host()).unwrap(), rustls::pki_types::ServerName::IpAddress(_)));
}

#[test]
fn parses_connect_and_rejects_invalid_uri_host_or_port() {
    for req_host in ["example.test:443", "example.test"] {
        let mut req = incoming_request(Method::CONNECT, "example.test:443", req_host);
        assert!(matches!(
            parse_request(&mut req),
            Ok(RequestKind::Connect { target }) if target == OutboundTarget::domain("example.test", 443).unwrap()
        ));
    }
    let mut connect_80 = incoming_request(Method::CONNECT, "example.test:80", "example.test");
    assert!(matches!(parse_request(&mut connect_80), Ok(RequestKind::Connect { .. })));

    let mut connect_no_host = Request::new(Empty::<Bytes>::new());
    *connect_no_host.method_mut() = Method::CONNECT;
    *connect_no_host.uri_mut() = "example.test:443".parse().unwrap();
    assert!(matches!(
        parse_request(&mut connect_no_host),
        Ok(RequestKind::Connect { target }) if target == OutboundTarget::domain("example.test", 443).unwrap()
    ));

    for mut bad in [
        incoming_request(Method::GET, "http://example.test:8080/", "example.test"),
        incoming_request(Method::GET, "http://example.test/path", "other.test"),
        incoming_request(Method::GET, "/path", "example.test"),
        incoming_request(Method::CONNECT, "example.test", "example.test"),
    ] {
        assert_eq!(parse_request(&mut bad).err(), Some(StatusCode::BAD_REQUEST));
    }
}

#[test]
fn strips_proxy_headers_keeps_origin_auth_and_handles_upgrade_tokens() {
    let mut request = incoming_request(Method::GET, "http://example.test/", "example.test");
    request.headers_mut().insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static("Basic dXNlcjpwYXNz"));
    request.headers_mut().insert(HeaderName::from_static("proxy-connection"), HeaderValue::from_static("keep-alive"));
    request.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer origin"));
    request.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("X-Remove, keep-alive"));
    request.headers_mut().insert("x-remove", HeaderValue::from_static("secret"));
    parse_request(&mut request).unwrap();
    assert!(!request.headers().contains_key(header::PROXY_AUTHORIZATION));
    assert!(!request.headers().contains_key(HeaderName::from_static("proxy-connection")));
    assert!(!request.headers().contains_key("x-remove"));
    assert!(!request.headers().contains_key(header::CONNECTION));
    assert_eq!(request.headers()[header::AUTHORIZATION], "Bearer origin");

    let mut upgrade_req = incoming_request(Method::GET, "http://example.test/upgrade", "example.test");
    upgrade_req.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
    upgrade_req.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("echo-v1"));
    upgrade_req.headers_mut().insert(header::TE, HeaderValue::from_static("trailers"));
    assert!(is_upgrade_request(upgrade_req.headers()));
    let RequestKind::Forward(_) = parse_request(&mut upgrade_req).unwrap() else {
        panic!("升级HTTP请求不应被分类为CONNECT");
    };
    assert!(header_has_token(upgrade_req.headers(), header::CONNECTION, "upgrade"));
    assert!(header_has_token(upgrade_req.headers(), header::CONNECTION, "te"));
    assert!(!header_has_token(upgrade_req.headers(), header::CONNECTION, "keep-alive"));
}

#[test]
fn sanitizes_response_headers_and_filters_request_and_response_trailers() {
    let mut resp_headers = http::HeaderMap::new();
    resp_headers.insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=origin"));
    resp_headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp_headers.insert(header::TRAILER, HeaderValue::from_static("Proxy-Authenticate, X-Remove"));
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("X-Remove, keep-alive"));
    let resp_blocked = sanitize_response_headers(&mut resp_headers, false);
    assert_eq!(resp_headers[header::PROXY_AUTHENTICATE], "Basic realm=origin");
    assert!(!resp_headers.contains_key(header::CONNECTION));
    assert_eq!(resp_headers[header::TRAILER], "Proxy-Authenticate");

    let mut resp_trailers = http::HeaderMap::new();
    resp_trailers.insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=origin"));
    resp_trailers.insert("x-remove", HeaderValue::from_static("private"));
    remove_trailer_fields(&mut resp_trailers, &resp_blocked);
    assert_eq!(resp_trailers[header::PROXY_AUTHENTICATE], "Basic realm=origin");
    assert!(!resp_trailers.contains_key("x-remove"));

    let mut req_headers = http::HeaderMap::new();
    req_headers.insert(header::TRAILER, HeaderValue::from_static("X-Trace, Proxy-Authorization, X-Remove"));
    req_headers.insert(header::CONNECTION, HeaderValue::from_static("X-Remove"));
    let req_blocked = strip_proxy_request_headers(&mut req_headers, false);
    assert_eq!(req_headers[header::TRAILER], "X-Trace");

    let mut req_trailers = http::HeaderMap::new();
    req_trailers.insert("x-trace", HeaderValue::from_static("ok"));
    req_trailers.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static("Basic invalid"));
    req_trailers.insert("x-remove", HeaderValue::from_static("private"));
    remove_trailer_fields(&mut req_trailers, &req_blocked);
    assert_eq!(req_trailers["x-trace"], "ok");
    assert!(!req_trailers.contains_key(header::PROXY_AUTHORIZATION));
    assert!(!req_trailers.contains_key("x-remove"));
}
