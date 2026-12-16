use std::future::Future;
use std::io;
use std::pin::Pin;

use futures_util::StreamExt;
use rtnetlink::packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::route::RouteHeader;
use rtnetlink::packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleHeader, RuleMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, IpVersion};

const RULE_TABLE_COMPAT: u32 = 252;

#[derive(Clone)]
pub(super) struct PolicyRule {
    pub ipv4: bool,
    pub table: u32,
    pub priority: u32,
    pub destination: Option<(std::net::IpAddr, u8)>,
    pub install: bool,
}

type NetlinkTask<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'static>>;

/// 清理并安装整组固定槽位规则，所有 netlink 操作共用一个线程、runtime 和连接。
pub(super) fn replace_add_rules(rules: &[PolicyRule]) -> io::Result<()> {
    let rules = rules.to_vec();
    run_with_handle(move |handle| -> NetlinkTask<()> {
        Box::pin(async move { apply_rule_slots(&handle, &rules, true).await })
    })
}

/// 清理整组固定槽位规则。
pub(super) fn replace_slots(rules: &[PolicyRule]) -> io::Result<()> {
    let rules = rules.to_vec();
    run_with_handle(move |handle| -> NetlinkTask<()> {
        Box::pin(async move { apply_rule_slots(&handle, &rules, false).await })
    })
}

async fn apply_rule_slots(
    handle: &Handle,
    rules: &[PolicyRule],
    add_rules: bool,
) -> io::Result<()> {
    let mut errors = Vec::new();
    for family in [IpVersion::V4, IpVersion::V6] {
        if !rules.iter().any(|rule| rule_address_family(rule) == family) {
            continue;
        }
        let current = list_family_rules_with(handle, family.clone()).await?;
        for current_rule in current {
            let priority = match rule_priority(&current_rule) {
                Ok(priority) => priority,
                Err(error) => {
                    errors.push(format!("读取现有 Linux 策略规则优先级失败：{error}"));
                    continue;
                }
            };
            let table = match rule_table(&current_rule) {
                Ok(table) => table,
                Err(error) => {
                    errors.push(format!("读取现有 Linux 策略规则表号失败：{error}"));
                    continue;
                }
            };
            if !rules.iter().any(|rule| {
                rule_address_family(rule) == family
                    && rule.priority == priority
                    && rule.table == table
            }) {
                continue;
            }
            if let Err(error) = handle.rule().del(current_rule).execute().await {
                errors.push(format!(
                    "删除固定槽位 Linux 策略规则失败：{}",
                    netlink_error(error)
                ));
            }
        }
    }

    if add_rules {
        for rule in rules.iter().filter(|rule| rule.install) {
            let mut request = handle.rule().add();
            *request.message_mut() = rule_message(rule);
            if let Err(error) = request.execute().await {
                errors.push(format!(
                    "添加 Linux 接管策略规则失败：{}",
                    netlink_error(error)
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("；")))
    }
}

fn rule_address_family(rule: &PolicyRule) -> IpVersion {
    if rule.ipv4 {
        IpVersion::V4
    } else {
        IpVersion::V6
    }
}

fn rule_table_header(table: u32) -> u8 {
    if table > u8::MAX as u32 {
        RULE_TABLE_COMPAT as u8
    } else {
        table as u8
    }
}

fn rule_message(rule: &PolicyRule) -> RuleMessage {
    let (destination, destination_prefix) =
        rule.destination.map_or((None, 0), |(destination, prefix)| {
            (Some(destination), prefix)
        });
    let mut message = RuleMessage::default();
    message.header = RuleHeader {
        family: if rule.ipv4 {
            rtnetlink::packet_route::AddressFamily::Inet
        } else {
            rtnetlink::packet_route::AddressFamily::Inet6
        },
        dst_len: destination_prefix,
        src_len: 0,
        tos: 0,
        table: rule_table_header(rule.table),
        action: RuleAction::ToTable,
        flags: RuleFlags::empty(),
    };
    message.attributes = vec![
        RuleAttribute::Table(rule.table),
        RuleAttribute::Priority(rule.priority),
    ];
    if let Some(destination) = destination {
        message
            .attributes
            .push(RuleAttribute::Destination(destination));
    }
    message
}

async fn list_family_rules_with(
    handle: &Handle,
    family: IpVersion,
) -> io::Result<Vec<RuleMessage>> {
    // RuleGetRequest 会隐藏转储响应头，因此使用 rtnetlink 的类型化 Handle 流，
    // 以便检测被中断或失败的多段转储。
    let mut rule = RuleMessage::default();
    rule.header.family = match &family {
        IpVersion::V4 => AddressFamily::Inet,
        IpVersion::V6 => AddressFamily::Inet6,
    };
    rule.header.dst_len = 0;
    rule.header.src_len = 0;
    rule.header.tos = 0;
    rule.header.action = RuleAction::Unspec;
    rule.header.table = RouteHeader::RT_TABLE_UNSPEC;

    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRule(rule));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    let mut request_handle = handle.clone();
    let mut stream = request_handle.request(request).map_err(netlink_error)?;
    let mut rules = Vec::new();
    let mut done = false;
    while let Some(message) = stream.next().await {
        if message.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::other(format!(
                "Linux {:?} 策略规则 dump 被内核标记为中断",
                family
            )));
        }

        match message.payload {
            NetlinkPayload::Done(done_message) => {
                if done_message.code != 0 {
                    return Err(io::Error::other(format!(
                        "Linux {:?} 策略规则 dump 失败，内核状态码：{}",
                        family, done_message.code
                    )));
                }
                done = true;
                break;
            }
            NetlinkPayload::Error(error) => {
                if error.code.is_some() {
                    return Err(error.to_io());
                }
            }
            NetlinkPayload::Overrun(_) => {
                return Err(io::Error::other("Linux 策略规则 dump 数据溢出"));
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)) => {
                rules.push(rule);
            }
            NetlinkPayload::InnerMessage(_) | NetlinkPayload::Noop => {}
            _ => {}
        }
    }

    if !done {
        return Err(io::Error::other(format!(
            "Linux {:?} 策略规则 dump 未收到完成消息",
            family
        )));
    }
    Ok(rules)
}

fn run_with_handle<T, F>(operation: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce(Handle) -> NetlinkTask<T> + Send + 'static,
{
    let worker = std::thread::Builder::new()
        .name("tun-policy-rules".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async move {
                let (mut connection, handle, _) = rtnetlink::new_connection()?;
                connection.set_forward_done(true);
                tokio::spawn(connection);
                operation(handle).await
            })
        })?;
    worker
        .join()
        .map_err(|_| io::Error::other("Linux 策略规则工作线程异常退出"))?
}

fn netlink_error(error: rtnetlink::Error) -> io::Error {
    match error {
        rtnetlink::Error::NetlinkError(error) => error.to_io(),
        other => io::Error::other(other.to_string()),
    }
}

fn rule_priority(rule: &RuleMessage) -> io::Result<u32> {
    unique_attribute_value(&rule.attributes, |attribute| match attribute {
        RuleAttribute::Priority(value) => Some(*value),
        _ => None,
    })
    .map(|value| value.unwrap_or(0))
    .ok_or_else(|| invalid_rule("Linux 策略规则包含重复的优先级属性"))
}

fn rule_table(rule: &RuleMessage) -> io::Result<u32> {
    unique_attribute_value(&rule.attributes, |attribute| match attribute {
        RuleAttribute::Table(value) => Some(*value),
        _ => None,
    })
    .map(|value| value.unwrap_or(rule.header.table as u32))
    .ok_or_else(|| invalid_rule("Linux 策略规则包含重复的路由表属性"))
}

fn unique_attribute_value(
    attributes: &[RuleAttribute],
    extract: impl Fn(&RuleAttribute) -> Option<u32>,
) -> Option<Option<u32>> {
    let mut result = None;
    for attribute in attributes {
        if let Some(value) = extract(attribute)
            && result.replace(value).is_some()
        {
            return None;
        }
    }
    Some(result)
}

fn invalid_rule(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
#[path = "linux_test.rs"]
mod tests;
