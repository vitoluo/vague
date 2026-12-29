use std::{future::Future, net::SocketAddr, pin::Pin, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use dnsbox::{
    Class as WireClass, Flags, Message as WireMessage, MessageBuilder, Name, NameBuf, Rtype,
    Section, edns::Opt,
};
use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{Instant, timeout_at},
};

use super::response::{self, EDNS_OPT_RTYPE, TSIG_RTYPE, has_additional_rtype};
use crate::routing::{ActiveRouteTable, RouteTable};

// 该期限限制 DNS 后端请求，不限制响应封装与缓存。
pub(super) const DNS_REQUEST_TIMEOUT: Duration = Duration::from_millis(2_000);
pub(super) const FIXED_DNS: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(119, 29, 29, 29)),
    53,
);
const EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;

pub(crate) type QueryFuture =
    Pin<Box<dyn Future<Output = Result<(SocketAddr, Vec<u8>)>> + Send + 'static>>;

/// DNS查询后端；接收查询名、记录类型和统一截止时间，并返回胜出上游地址及响应报文。
pub(crate) trait DnsBackend: Send + Sync {
    fn query(&self, qname: String, qtype: u16, deadline: Instant) -> QueryFuture;

    fn query_server(
        &self,
        _server: SocketAddr,
        qname: String,
        qtype: u16,
        _require_edns: bool,
        deadline: Instant,
    ) -> QueryFuture {
        self.query(qname, qtype, deadline)
    }
}

pub(super) struct RoutedDnsBackend {
    pub(super) active_routes: ActiveRouteTable,
    pub(super) server: SocketAddr,
}

impl DnsBackend for RoutedDnsBackend {
    fn query(&self, qname: String, qtype: u16, deadline: Instant) -> QueryFuture {
        self.query_server(self.server, qname, qtype, false, deadline)
    }

    fn query_server(
        &self,
        server: SocketAddr,
        qname: String,
        qtype: u16,
        require_edns: bool,
        deadline: Instant,
    ) -> QueryFuture {
        let route_table = self.active_routes.load();
        Box::pin(async move {
            let request_wire = build_query_wire(&qname, qtype, require_edns)?;
            let wire =
                exchange_udp(route_table, server, &request_wire, deadline, require_edns).await?;
            Ok((server, wire))
        })
    }
}

pub(super) fn build_query_wire(qname: &str, qtype: u16, require_edns: bool) -> Result<Vec<u8>> {
    let name = NameBuf::from_str(qname)?;
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(rand::random());
    builder.set_flags(Flags::default().with_rd(true));
    builder.push_question(&name, Rtype::new(qtype), WireClass::IN)?;
    if require_edns || matches!(qtype, 64 | 65) {
        builder.push_additional(
            Name::ROOT,
            WireClass::new(EDNS_UDP_PAYLOAD_SIZE),
            0,
            &Opt::EMPTY,
        )?;
    }
    Ok(builder.finish())
}

/// 判断 DNS 报文的 Additional 段是否携带 EDNS0 OPT（RR type `41`）。
#[cfg(test)]
pub(super) fn has_opt_record(wire: &[u8]) -> Result<bool> {
    let message = WireMessage::parse_validated(wire)?;
    has_additional_rtype(&message, EDNS_OPT_RTYPE)
}

/// 若原始请求报文不含 OPT 则追加 `OPT(udp=1232)` 并返回 `(wire, true)`；
/// 包含 TSIG（RR type `250`）时跳过改写、记告警并返回 `(wire, false)`。
pub(super) fn ensure_request_opt(request_wire: &[u8]) -> Result<(Vec<u8>, bool)> {
    let message = WireMessage::parse_validated(request_wire)?;
    if has_additional_rtype(&message, EDNS_OPT_RTYPE)? {
        return Ok((request_wire.to_vec(), true));
    }
    if has_additional_rtype(&message, TSIG_RTYPE)? {
        crate::log::warning(format_args!(
            "防污染 DNS 请求包含 TSIG 签名记录，已跳过追加 EDNS0 OPT 改写"
        ));
        return Ok((request_wire.to_vec(), false));
    }

    let mut builder = MessageBuilder::new_vec();
    builder.set_id(message.id());
    builder.set_flags(message.flags());
    builder.set_rcode(message.flags().rcode());
    for question in message.questions() {
        builder.copy_question(&question?)?;
    }
    for (section, records) in [
        (Section::Answer, message.answers()),
        (Section::Authority, message.authority()),
        (Section::Additional, message.additional()),
    ] {
        for record in records {
            let record = record?;
            let data = record.data()?;
            builder.push_record(section, record.name(), record.class(), record.ttl(), &data)?;
        }
    }
    builder.push_additional(
        Name::ROOT,
        WireClass::new(EDNS_UDP_PAYLOAD_SIZE),
        0,
        &Opt::EMPTY,
    )?;
    Ok((builder.finish(), true))
}

/// 同组多上游并发竞速：空组返回错误，单个直接 await，多个取首个合法响应并取消其余任务。
pub(super) async fn race_group(
    servers: &[SocketAddr],
    make_future: impl Fn(SocketAddr) -> QueryFuture,
) -> Result<(SocketAddr, Vec<u8>)> {
    if servers.is_empty() {
        bail!("DNS上游服务器列表为空");
    }
    if let [single] = servers {
        return make_future(*single).await;
    }

    let mut tasks = JoinSet::new();
    for &server in servers {
        tasks.spawn(make_future(server));
    }
    let mut last_err = None;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(result)) => {
                tasks.abort_all();
                return Ok(result);
            }
            Ok(Err(error)) => last_err = Some(error),
            Err(error) => last_err = Some(anyhow!("DNS竞速任务异常结束：{error}")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("DNS上游查询均失败")))
}

pub(super) async fn exchange_udp(
    route_table: Option<Arc<RouteTable>>,
    server: SocketAddr,
    request_wire: &[u8],
    deadline: Instant,
    require_edns: bool,
) -> Result<Vec<u8>> {
    let socket = match route_table {
        Some(route_table) => {
            let socket = route_table.create_udp_socket(server)?;
            #[cfg(target_os = "linux")]
            crate::platform::firewall::linux::set_socket_mark(
                &socket,
                crate::platform::firewall::linux::DNS_BYPASS_MARK,
            )?;
            socket.into()
        }
        None => {
            let bind_addr: SocketAddr = if server.is_ipv4() {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            };
            std::net::UdpSocket::bind(bind_addr)?
        }
    };
    exchange_prebound_udp(socket, server, request_wire, deadline, require_edns).await
}

pub(super) async fn exchange_prebound_udp(
    socket: std::net::UdpSocket,
    server: SocketAddr,
    request_wire: &[u8],
    deadline: Instant,
    require_edns: bool,
) -> Result<Vec<u8>> {
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;

    let send_result = timeout_at(deadline, socket.send_to(request_wire, server)).await;
    let sent = send_result.context("DNS查询超时")??;
    if sent != request_wire.len() {
        bail!("DNS请求报文未完整发送");
    }

    let mut buffer = vec![0_u8; 4096];
    loop {
        let receive_result = timeout_at(deadline, socket.recv_from(&mut buffer)).await;
        let (length, source) = receive_result.context("DNS查询超时")??;
        if source != server {
            continue;
        }
        let Some(slice) = buffer.get(..length) else {
            continue;
        };
        if response::validate_wire_response_checked(slice, request_wire, true, require_edns).is_err()
        {
            continue;
        }
        buffer.truncate(length);
        return Ok(buffer);
    }
}
