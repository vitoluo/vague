use std::{cell::RefCell, io};

use super::{apply_proxy_bypass, apply_system_proxy, proxy_bypass_string};

#[test]
fn proxy_bypass_string_trims_and_skips_empty_entries() {
    assert_eq!(proxy_bypass_string(&[]), "");
    assert_eq!(proxy_bypass_string(&[" ".to_owned(), "\t".to_owned()]), "");
    assert_eq!(
        proxy_bypass_string(&[
            " localhost ".to_owned(),
            "".to_owned(),
            " 127.0.0.1 ".to_owned()
        ]),
        "localhost,127.0.0.1"
    );
}

#[test]
fn apply_system_proxy_enables_http_only_in_order_and_stops_on_error() {
    let steps = RefCell::new(Vec::new());
    let record = |name: &'static str| {
        steps.borrow_mut().push(name);
        Ok(())
    };

    apply_system_proxy(
        true,
        || record("https"),
        || record("http"),
        || record("bypass"),
        || record("enable"),
    )
    .expect("开启编排应成功");

    assert_eq!(*steps.borrow(), vec!["https", "http", "bypass", "enable"]);

    let failed_steps = RefCell::new(Vec::new());
    let error = apply_system_proxy(
        true,
        || {
            failed_steps.borrow_mut().push("https");
            Ok(())
        },
        || {
            failed_steps.borrow_mut().push("http");
            Err(io::Error::other("写入 HTTP 失败"))
        },
        || {
            failed_steps.borrow_mut().push("bypass");
            Ok(())
        },
        || {
            failed_steps.borrow_mut().push("enable");
            Ok(())
        },
    )
    .expect_err("中途中止应返回错误");

    assert_eq!(error.to_string(), "写入 HTTP 失败");
    assert_eq!(*failed_steps.borrow(), vec!["https", "http"]);
}

#[test]
fn apply_system_proxy_disable_only_toggles_enable() {
    let steps = RefCell::new(Vec::new());

    apply_system_proxy(
        false,
        || {
            steps.borrow_mut().push("https");
            Ok(())
        },
        || {
            steps.borrow_mut().push("http");
            Ok(())
        },
        || {
            steps.borrow_mut().push("bypass");
            Ok(())
        },
        || {
            steps.borrow_mut().push("enable");
            Ok(())
        },
    )
    .expect("关闭编排应成功");

    assert_eq!(*steps.borrow(), vec!["enable"]);
}

#[test]
fn apply_proxy_bypass_respects_enable_state_and_propagates_errors() {
    let skipped = RefCell::new(Vec::new());
    apply_proxy_bypass(
        || Ok(false),
        || {
            skipped.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect("未启用时应跳过绕过列表更新");
    assert!(skipped.borrow().is_empty());

    let applied = RefCell::new(Vec::new());
    apply_proxy_bypass(
        || Ok(true),
        || {
            applied.borrow_mut().push("bypass");
            Ok(())
        },
    )
    .expect("启用时应执行绕过列表更新");
    assert_eq!(*applied.borrow(), vec!["bypass"]);

    let error = apply_proxy_bypass(
        || Err(io::Error::other("读取启用状态失败")),
        || panic!("读取失败时不应调用 set_bypass"),
    )
    .expect_err("查询错误应透传");
    assert_eq!(error.to_string(), "读取启用状态失败");
}
