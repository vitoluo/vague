use super::{open_url_error, set_system_proxy};

#[test]
fn open_url_error_does_not_include_functional_secret_url() {
    let functional_url =
        "http://user:pass@127.0.0.1:20001/ui/#/setup?hostname=127.0.0.1&secret=api-secret-sentinel";
    let error = open_url_error(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("未找到浏览器：{functional_url}"),
    ));

    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error.to_string().contains("打开 URL 失败"));
    assert!(error.to_string().contains("未找到浏览器"));
    assert!(!error.to_string().contains("user:pass"));
    assert!(!error.to_string().contains("api-secret-sentinel"));
    assert!(!error.to_string().contains(functional_url));
}

#[test]
fn rejects_zero_port_when_enabling_system_proxy() {
    let error =
        set_system_proxy("127.0.0.1", 0, true, &[]).expect_err("启用代理时端口为零应被拒绝");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "没有可用的 HTTP 代理端口");
}
