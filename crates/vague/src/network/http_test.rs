use super::{
    download_bytes_with_proxy, get_json, is_loopback_target, resolve_redirect, sanitize_url,
};
use http::Uri;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn request_diagnostics_do_not_include_url_query_secrets() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!(
        "http://{}/diagnostic?token=api-secret-sentinel",
        listener.local_addr().unwrap()
    );
    let error = crate::runtime::block(get_json::<serde_json::Value>(
        &url,
        None,
        None,
        Duration::from_millis(50),
    ))
    .unwrap_err();
    assert!(!error.to_string().contains("api-secret-sentinel"));
    assert!(!format!("{error:?}").contains("api-secret-sentinel"));
}

#[test]
fn loopback_target_detection_covers_ipv4_ipv6_and_localhost() {
    for url in [
        "http://127.0.0.1:9090/configs",
        "http://localhost:9090/version",
        "http://LOCALHOST:8080/",
        "http://[::1]:9090/rules",
    ] {
        let uri: Uri = url.parse().unwrap();
        assert!(is_loopback_target(&uri), "expected loopback for {url}");
    }

    for url in [
        "https://example.com/ruleset.yaml",
        "http://external.invalid:8080/a",
        "http://203.0.113.10/test",
    ] {
        let uri: Uri = url.parse().unwrap();
        assert!(!is_loopback_target(&uri), "expected non-loopback for {url}");
    }
}

#[tokio::test]
async fn external_http_uses_absolute_form_via_proxy_while_loopback_bypasses_proxy() {
    let captured_proxy_req = Arc::new(Mutex::new(String::new()));
    let captured_proxy_clone = Arc::clone(&captured_proxy_req);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let proxy_task = tokio::spawn(async move {
        let (mut socket, _) = proxy_listener.accept().await.unwrap();
        let mut buf = [0_u8; 2048];
        let n = socket.read(&mut buf).await.unwrap();
        *captured_proxy_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = b"proxied-bytes-\x00\xff";
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(header.as_bytes()).await.unwrap();
        socket.write_all(body).await.unwrap();
    });

    // 1. 外部 HTTP 请求走代理 absolute-form。
    let bytes = download_bytes_with_proxy(
        "http://ruleset.external.invalid:8080/sub/list.txt?token=1",
        Duration::from_secs(2),
        Some(Some(proxy_addr)),
    )
    .await
    .unwrap();
    assert_eq!(bytes, b"proxied-bytes-\x00\xff");
    let raw_req = captured_proxy_req.lock().unwrap().clone();
    assert!(
        raw_req
            .starts_with("GET http://ruleset.external.invalid:8080/sub/list.txt?token=1 HTTP/1.1"),
        "unexpected proxy request: {raw_req}"
    );
    proxy_task.await.unwrap();

    // 2. 本机回环请求绕过代理直接连向目标端口。
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let direct_task = tokio::spawn(async move {
        let (mut socket, _) = direct_listener.accept().await.unwrap();
        let mut buf = [0_u8; 1024];
        let n = socket.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("GET /clash/configs HTTP/1.1"));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect")
            .await
            .unwrap();
    });

    let dead_proxy: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let direct_bytes = download_bytes_with_proxy(
        &format!("http://{direct_addr}/clash/configs"),
        Duration::from_secs(2),
        Some(Some(dead_proxy)),
    )
    .await
    .unwrap();
    assert_eq!(direct_bytes, b"direct");
    direct_task.await.unwrap();
}

#[tokio::test]
async fn external_https_sends_connect_with_original_domain_and_tls_client_hello() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let seen_connect = Arc::new(Mutex::new(String::new()));
    let seen_tls = Arc::new(Mutex::new(Vec::<u8>::new()));
    let seen_connect_task = Arc::clone(&seen_connect);
    let seen_tls_task = Arc::clone(&seen_tls);

    let proxy_task = tokio::spawn(async move {
        let (mut socket, _) = proxy_listener.accept().await.unwrap();
        let mut buf = [0_u8; 1024];
        let n = socket.read(&mut buf).await.unwrap();
        *seen_connect_task.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();

        let mut tls_buf = [0_u8; 2048];
        let tls_n = socket.read(&mut tls_buf).await.unwrap();
        *seen_tls_task.lock().unwrap() = tls_buf[..tls_n].to_vec();
    });

    let err = download_bytes_with_proxy(
        "https://secret-sni.external.invalid:8443/rules.yaml",
        Duration::from_secs(2),
        Some(Some(proxy_addr)),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("TLS"));
    proxy_task.await.unwrap();

    let connect_req = seen_connect.lock().unwrap().clone();
    assert!(
        connect_req.starts_with("CONNECT secret-sni.external.invalid:8443 HTTP/1.1"),
        "unexpected CONNECT request: {connect_req}"
    );
    let tls_hello = seen_tls.lock().unwrap().clone();
    assert!(!tls_hello.is_empty());
    assert!(
        tls_hello
            .windows(b"secret-sni.external.invalid".len())
            .any(|w| w == b"secret-sni.external.invalid"),
        "CONNECT 隧道后的 TLS ClientHello 必须包含原始域名 SNI"
    );
}

#[test]
fn sanitize_url_strips_userinfo_query_and_fragment_including_invalid_uri() {
    assert_eq!(
        sanitize_url("https://alice:pw123@example.com:8443/sub/list.yaml?token=abc"),
        "https://example.com:8443/sub/list.yaml"
    );
    assert_eq!(
        sanitize_url("https://alice:pw123@example.com/sub/list.yaml?token=abc#sec"),
        "https://example.com/sub/list.yaml"
    );
    assert_eq!(
        sanitize_url("http://user:pass@bad host/path?secret=xyz#frag"),
        "http://bad host/path"
    );
}

#[test]
fn resolve_redirect_handles_query_only_fragments_and_case_insensitive_scheme() {
    let base: Uri = "https://example.com/dir/page.yaml?old=1".parse().unwrap();

    let query_only = resolve_redirect(&base, "?token=new&v=2#section").unwrap();
    assert_eq!(
        query_only.to_string(),
        "https://example.com/dir/page.yaml?token=new&v=2"
    );

    let root_base: Uri = "https://example.com".parse().unwrap();
    let root_query = resolve_redirect(&root_base, "?a=1").unwrap();
    assert_eq!(root_query.to_string(), "https://example.com/?a=1");

    let abs_upper = resolve_redirect(&base, "HTTPS://cdn.example.org/x.yaml?k=1#top").unwrap();
    assert_eq!(abs_upper.to_string(), "https://cdn.example.org/x.yaml?k=1");

    let rel_with_frag = resolve_redirect(&base, "next.yaml?x=1#part").unwrap();
    assert_eq!(
        rel_with_frag.to_string(),
        "https://example.com/dir/next.yaml?x=1"
    );

    let frag_only = resolve_redirect(&base, "#only-fragment").unwrap();
    assert_eq!(
        frag_only.to_string(),
        "https://example.com/dir/page.yaml?old=1"
    );
}
