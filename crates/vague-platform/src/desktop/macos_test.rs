use std::{cell::RefCell, io};

use super::{apply_proxy_bypass, apply_system_proxy, proxy_bypass_string, resolve_primary_service};

#[test]
fn proxy_bypass_string_uses_empty_sentinel_and_trims_entries() {
    assert_eq!(proxy_bypass_string(&[]), "Empty");
    assert_eq!(
        proxy_bypass_string(&[" ".to_owned(), "\t".to_owned()]),
        "Empty"
    );
    assert_eq!(
        proxy_bypass_string(&[
            " localhost ".to_owned(),
            "".to_owned(),
            " example.com ".to_owned()
        ]),
        "localhost,example.com"
    );
}

#[test]
fn resolve_primary_service_prefers_ipv4_and_falls_back_to_ipv6() {
    let mut ipv4_queries = Vec::new();
    let found_ipv4 = resolve_primary_service(|key| {
        ipv4_queries.push(key.to_owned());
        (key == "State:/Network/Global/IPv4").then_some("uuid-v4")
    });
    assert_eq!(found_ipv4, Some("uuid-v4"));
    assert_eq!(ipv4_queries, vec!["State:/Network/Global/IPv4"]);

    let mut fallback_queries = Vec::new();
    let found_ipv6 = resolve_primary_service(|key| {
        fallback_queries.push(key.to_owned());
        (key == "State:/Network/Global/IPv6").then_some("uuid-v6")
    });
    assert_eq!(found_ipv6, Some("uuid-v6"));
    assert_eq!(
        fallback_queries,
        vec!["State:/Network/Global/IPv4", "State:/Network/Global/IPv6",]
    );

    let missing = resolve_primary_service::<&str>(|_| None);
    assert_eq!(missing, None);
}

#[test]
fn apply_system_proxy_runs_http_only_steps_in_order_and_stops_on_error() {
    let steps = RefCell::new(Vec::new());
    let record = |name: &'static str| {
        steps.borrow_mut().push(name);
        Ok(())
    };

    apply_system_proxy(|| record("https"), || record("http"), || record("bypass"))
        .expect("设置编排应成功");

    assert_eq!(*steps.borrow(), vec!["https", "http", "bypass"]);

    let failed_steps = RefCell::new(Vec::new());
    let error = apply_system_proxy(
        || {
            failed_steps.borrow_mut().push("https");
            Ok(())
        },
        || {
            failed_steps.borrow_mut().push("http");
            Err(io::Error::other("设置 HTTP 代理失败"))
        },
        || {
            failed_steps.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect_err("中途中止应返回错误");

    assert_eq!(error.to_string(), "设置 HTTP 代理失败");
    assert_eq!(*failed_steps.borrow(), vec!["https", "http"]);
}

#[test]
fn apply_proxy_bypass_checks_http_or_https_and_propagates_errors() {
    let short_circuit_steps = RefCell::new(Vec::new());
    apply_proxy_bypass(
        || {
            short_circuit_steps.borrow_mut().push("http_enabled");
            Ok(true)
        },
        || {
            short_circuit_steps.borrow_mut().push("https_enabled");
            Ok(false)
        },
        || {
            short_circuit_steps.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect("HTTP 启用时应短路并更新绕过列表");
    assert_eq!(
        *short_circuit_steps.borrow(),
        vec!["http_enabled", "bypass"]
    );

    let https_only_steps = RefCell::new(Vec::new());
    apply_proxy_bypass(
        || {
            https_only_steps.borrow_mut().push("http_enabled");
            Ok(false)
        },
        || {
            https_only_steps.borrow_mut().push("https_enabled");
            Ok(true)
        },
        || {
            https_only_steps.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect("仅 HTTPS 启用时也应更新绕过列表");
    assert_eq!(
        *https_only_steps.borrow(),
        vec!["http_enabled", "https_enabled", "bypass"]
    );

    let disabled_steps = RefCell::new(Vec::new());
    apply_proxy_bypass(
        || {
            disabled_steps.borrow_mut().push("http_enabled");
            Ok(false)
        },
        || {
            disabled_steps.borrow_mut().push("https_enabled");
            Ok(false)
        },
        || {
            disabled_steps.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect("HTTP 与 HTTPS 均关闭时应跳过绕过列表更新");
    assert_eq!(
        *disabled_steps.borrow(),
        vec!["http_enabled", "https_enabled"]
    );

    let query_error = apply_proxy_bypass(
        || Err(io::Error::other("读取 HTTP 代理状态失败")),
        || Ok(true),
        || panic!("读取失败时不应调用 set_bypass"),
    )
    .expect_err("查询错误应透传");
    assert_eq!(query_error.to_string(), "读取 HTTP 代理状态失败");
}
