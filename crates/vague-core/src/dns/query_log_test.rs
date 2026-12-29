use std::{
    io,
    net::Ipv4Addr,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, bail};
use dnsbox::{Class as WireClass, Flags, MessageBuilder, NameBuf, Rtype, Section, rdata::A};

use super::tests::resolver_with_backend;
use crate::dns::FakeIpManager;

static DNS_LOG_TEST_MUTEX: Mutex<()> = Mutex::new(());

struct HookResetGuard;

impl Drop for HookResetGuard {
    fn drop(&mut self) {
        vague_common::log::set_hook(None);
    }
}

fn with_dns_log_capture(run: impl Future<Output = Vec<(String, String)>>) -> Vec<(String, String)> {
    let _guard = DNS_LOG_TEST_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _reset = HookResetGuard;
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&logs);
    vague_common::log::set_hook(Some(Arc::new(move |_, level, msg| {
        sink.lock().unwrap().push((level.to_owned(), msg.to_owned()));
    })));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run);
    logs.lock().unwrap().clone()
}

fn a_request(id: u16, qname: &str) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    let name = NameBuf::from_str(qname).unwrap();
    builder
        .push_question(&name, Rtype::A, WireClass::IN)
        .unwrap();
    builder.finish()
}

#[test]
fn query_wire_with_logs_ok_timeout_and_err_with_flow_id() {
    let captured = with_dns_log_capture(async {
        let fake_ips = Arc::new(FakeIpManager::default());
        let ok_resolver = resolver_with_backend(Arc::clone(&fake_ips), |qname, qtype| {
            Box::pin(async move {
                let owner = NameBuf::from_str(&qname)?;
                let mut builder = MessageBuilder::new_vec();
                builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
                builder.push_question(&owner, Rtype::new(qtype), WireClass::IN)?;
                builder.push_record(
                    Section::Answer,
                    &owner,
                    WireClass::IN,
                    60,
                    &A::new(Ipv4Addr::new(192, 0, 2, 10)),
                )?;
                Ok((crate::dns::upstream::FIXED_DNS, builder.finish()))
            })
        });
        ok_resolver
            .query_wire_for_flow(&a_request(1, "ok.example."), 9001)
            .await
            .unwrap();

        let timeout_resolver = resolver_with_backend(Arc::clone(&fake_ips), |_, _| {
            Box::pin(async move {
                Err::<(std::net::SocketAddr, Vec<u8>), _>(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mock timeout",
                ))
                .context("DNS查询超时")
            })
        });
        let _ = timeout_resolver
            .query_wire_for_flow(&a_request(2, "timeout.example."), 9002)
            .await;

        let err_resolver = resolver_with_backend(fake_ips, |_, _| {
            Box::pin(async move { bail!("mock upstream failure") })
        });
        let _ = err_resolver
            .query_wire_for_flow(&a_request(3, "err.example."), 9003)
            .await;

        Vec::new()
    });

    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "DEBUG"
            && msg.contains("flow_id=9001")
            && msg.contains("status=ok")
            && msg.contains("qname=ok.example")
    }));
    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "WARN"
            && msg.contains("flow_id=9002")
            && msg.contains("status=timeout")
            && msg.contains("qname=timeout.example")
    }));
    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "ERROR"
            && msg.contains("flow_id=9003")
            && msg.contains("status=err")
            && msg.contains("qname=err.example")
    }));
}

#[test]
fn query_mode_with_logs_ok_timeout_and_err_with_scoped_flow_id() {
    let captured = with_dns_log_capture(async {
        let fake_ips = Arc::new(FakeIpManager::default());
        let ok_resolver = resolver_with_backend(Arc::clone(&fake_ips), |qname, qtype| {
            Box::pin(async move {
                let owner = NameBuf::from_str(&qname)?;
                let mut builder = MessageBuilder::new_vec();
                builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
                builder.push_question(&owner, Rtype::new(qtype), WireClass::IN)?;
                builder.push_record(
                    Section::Answer,
                    &owner,
                    WireClass::IN,
                    60,
                    &A::new(Ipv4Addr::new(192, 0, 2, 11)),
                )?;
                Ok((crate::dns::upstream::FIXED_DNS, builder.finish()))
            })
        });
        ok_resolver
            .query_real_for_flow("mode-ok.example", 1, 9101)
            .await
            .unwrap();

        let timeout_resolver = resolver_with_backend(Arc::clone(&fake_ips), |_, _| {
            Box::pin(async move {
                let res = tokio::time::timeout(
                    Duration::from_nanos(1),
                    std::future::pending::<(std::net::SocketAddr, Vec<u8>)>(),
                )
                .await;
                Ok(res?)
            })
        });
        let _ = timeout_resolver
            .query_real_for_flow("mode-timeout.example", 1, 9102)
            .await;

        let err_resolver = resolver_with_backend(fake_ips, |_, _| {
            Box::pin(async move { bail!("mode upstream failure") })
        });
        let _ = err_resolver
            .query_real_for_flow("mode-err.example", 1, 9103)
            .await;

        Vec::new()
    });

    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "DEBUG"
            && msg.contains("flow_id=9101")
            && msg.contains("status=ok")
            && msg.contains("qname=mode-ok.example")
    }));
    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "WARN"
            && msg.contains("flow_id=9102")
            && msg.contains("status=timeout")
            && msg.contains("qname=mode-timeout.example")
    }));
    assert!(captured.iter().any(|(lvl, msg)| {
        lvl == "ERROR"
            && msg.contains("flow_id=9103")
            && msg.contains("status=err")
            && msg.contains("qname=mode-err.example")
    }));
}
