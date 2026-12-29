use std::{borrow::Cow, io, os::fd::AsRawFd};

use nftables::batch::Batch;
use nftables::expr::{Expression, Meta, MetaKey, NamedExpression, Payload, PayloadField};
use nftables::helper;
use nftables::schema::{Chain, NfListObject, Nftables, Rule, Table};
use nftables::stmt::{Match, NAT, NATFamily, Operator, Statement};
use nftables::types::{NfChainType, NfFamily, NfHook};

/// Linux 固定 DNS 出站 socket 的放行 fwmark，供 nftables `nat output` 精确跳过 DNAT。
pub const DNS_BYPASS_MARK: u32 = 0x5641_4745;

/// Linux nftables 输出 NAT 表参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFirewallConfig {
    pub table_name: String,
    pub chain_name: String,
    pub comment_prefix: String,
    pub allow_interfaces: Vec<String>,
    pub bypass_mark: Option<u32>,
    pub port: u16,
    pub v4_target: String,
    pub v6_target: Option<String>,
}

/// 为当前 socket 设置 Linux `SO_MARK`，使匹配的 DNS 防泄漏规则放行该出站流量。
pub fn set_socket_mark(socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    // SAFETY: `socket` 为有效 fd，`mark` 为栈上有效的 `u32` 值且长度与 `libc::c_uint` 一致。
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const mark).cast(),
            size_of_val(&mark) as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 持有当前实例创建的 nftables 表。
pub struct LinuxFirewall {
    table_name: String,
    finished: bool,
}

impl LinuxFirewall {
    pub fn install(config: LinuxFirewallConfig) -> io::Result<Self> {
        helper::apply_ruleset(&ruleset(&config))
            .map_err(|error| nft_error("创建 nftables 规则失败", error))?;
        Ok(Self {
            table_name: config.table_name,
            finished: false,
        })
    }

    pub fn cleanup(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        remove_table(&self.table_name)?;
        self.finished = true;
        Ok(())
    }

    /// 终结清理当前规则；失败后也不会在析构时再次尝试清理。
    pub fn close(mut self) -> io::Result<()> {
        let result = self.cleanup();
        self.finished = true;
        result
    }
}

impl Drop for LinuxFirewall {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn ruleset(config: &LinuxFirewallConfig) -> Nftables<'static> {
    let mut batch = Batch::new();
    batch.add(table(&config.table_name));
    batch.delete(table(&config.table_name));
    batch.add(table(&config.table_name));
    batch.add(NfListObject::Chain(Chain {
        family: NfFamily::INet,
        table: config.table_name.clone().into(),
        name: config.chain_name.clone().into(),
        newname: None,
        handle: None,
        _type: Some(NfChainType::NAT),
        hook: Some(NfHook::Output),
        prio: Some(-100),
        dev: None,
        policy: None,
    }));

    if let Some(mark) = config.bypass_mark {
        batch.add(NfListObject::Rule(rule(
            &config.table_name,
            &config.chain_name,
            &config.comment_prefix,
            "allow-mark",
            vec![
                match_statement(meta(MetaKey::Mark), Expression::Number(mark)),
                Statement::Accept(None),
            ],
        )));
    }

    for (index, interface) in config.allow_interfaces.iter().enumerate() {
        batch.add(NfListObject::Rule(rule(
            &config.table_name,
            &config.chain_name,
            &config.comment_prefix,
            &format!("allow-{index}"),
            vec![
                match_statement(
                    meta(MetaKey::Oifname),
                    Expression::String(Cow::Owned(interface.clone())),
                ),
                Statement::Accept(None),
            ],
        )));
    }

    for protocol in ["tcp", "udp"] {
        let mut targets = vec![("ipv4", config.v4_target.as_str(), NATFamily::IP)];
        if let Some(v6_target) = config.v6_target.as_deref() {
            targets.push(("ipv6", v6_target, NATFamily::IP6));
        }
        for (family, target, nat_family) in targets {
            batch.add(NfListObject::Rule(rule(
                &config.table_name,
                &config.chain_name,
                &config.comment_prefix,
                &format!("{protocol}-{family}"),
                vec![
                    match_statement(meta(MetaKey::L4proto), Expression::String(protocol.into())),
                    match_statement(meta(MetaKey::Nfproto), Expression::String(family.into())),
                    match_statement(
                        Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                            PayloadField {
                                protocol: protocol.into(),
                                field: "dport".into(),
                            },
                        ))),
                        Expression::Number(config.port.into()),
                    ),
                    Statement::DNAT(Some(NAT {
                        addr: Some(Expression::String(Cow::Owned(target.to_owned()))),
                        family: Some(nat_family),
                        port: Some(Expression::Number(config.port.into())),
                        flags: None,
                    })),
                ],
            )));
        }
    }
    batch.to_nftables()
}

fn table(name: &str) -> NfListObject<'static> {
    NfListObject::Table(Table {
        family: NfFamily::INet,
        name: name.to_owned().into(),
        handle: None,
    })
}

fn rule(
    table_name: &str,
    chain_name: &str,
    comment_prefix: &str,
    purpose: &str,
    expr: Vec<Statement<'static>>,
) -> Rule<'static> {
    Rule {
        family: NfFamily::INet,
        table: table_name.to_owned().into(),
        chain: chain_name.to_owned().into(),
        expr: expr.into(),
        handle: None,
        index: None,
        comment: Some(format!("{comment_prefix}:{purpose}").into()),
    }
}

fn match_statement(left: Expression<'static>, right: Expression<'static>) -> Statement<'static> {
    Statement::Match(Match {
        left,
        right,
        op: Operator::EQ,
    })
}

fn meta(key: MetaKey) -> Expression<'static> {
    Expression::Named(NamedExpression::Meta(Meta { key }))
}

fn remove_table(table_name: &str) -> io::Result<()> {
    let mut batch = Batch::new();
    batch.add(table(table_name));
    batch.delete(table(table_name));
    helper::apply_ruleset(&batch.to_nftables())
        .map_err(|error| nft_error("删除 nftables 表失败", error))
}

fn nft_error(context: &str, error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{context}：{error}"))
}

#[cfg(test)]
#[path = "linux_test.rs"]
mod tests;
