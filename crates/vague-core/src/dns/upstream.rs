use std::{future::Future, net::SocketAddr, pin::Pin, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use dnsbox::{Class as WireClass, Flags, MessageBuilder, NameBuf, Rtype, edns::Opt};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

use super::response;
use crate::routing::{ActiveRouteTable, RouteTable};

// 该期限限制 DNS 后端请求，不限制响应封装与缓存。
pub(super) const DNS_REQUEST_TIMEOUT: Duration = Duration::from_millis(2_000);
pub(super) const FIXED_DNS: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(119, 29, 29, 29)),
    53,
);

pub(crate) type QueryFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'static>>;

/// DNS查询后端；接收查询名、记录类型和统一截止时间，并返回上游响应报文。
pub(crate) trait DnsBackend: Send + Sync {
    fn query(&self, qname: String, qtype: u16, deadline: Instant) -> QueryFuture;
}

pub(super) struct RoutedDnsBackend {
    pub(super) active_routes: ActiveRouteTable,
    pub(super) server: SocketAddr,
}

impl DnsBackend for RoutedDnsBackend {
    fn query(&self, qname: String, qtype: u16, deadline: Instant) -> QueryFuture {
        let route_table = self.active_routes.load();
        let server = self.server;
        Box::pin(async move {
            let request_wire = build_query_wire(&qname, qtype)?;
            let wire = exchange_udp(route_table, server, &request_wire, deadline).await?;
            response::validate_wire_response(&wire, &request_wire, true)?;
            Ok(wire)
        })
    }
}

fn build_query_wire(qname: &str, qtype: u16) -> Result<Vec<u8>> {
    let name = NameBuf::from_str(qname)?;
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(rand::random());
    builder.set_flags(Flags::default().with_rd(true));
    builder.push_question(&name, Rtype::new(qtype), WireClass::IN)?;
    if matches!(qtype, 64 | 65) {
        let root = NameBuf::from_str(".")?;
        builder.push_additional(&root, WireClass::new(1232), 0, &Opt::EMPTY)?;
    }
    Ok(builder.finish())
}

pub(super) async fn exchange_udp(
    route_table: Option<Arc<RouteTable>>,
    server: SocketAddr,
    request_wire: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>> {
    let socket = match route_table {
        Some(route_table) => route_table.create_udp_socket(server)?.into(),
        None => {
            let bind_addr: SocketAddr = if server.is_ipv4() {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            };
            std::net::UdpSocket::bind(bind_addr)?
        }
    };
    exchange_prebound_udp(socket, server, request_wire, deadline).await
}

pub(super) async fn exchange_prebound_udp(
    socket: std::net::UdpSocket,
    server: SocketAddr,
    request_wire: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>> {
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;

    let send_result = timeout_at(deadline, socket.send_to(request_wire, server)).await;
    let sent = send_result.context("固定DNS查询超时")??;
    if sent != request_wire.len() {
        bail!("固定DNS请求报文未完整发送");
    }

    let mut buffer = vec![0_u8; 4096];
    let receive_result = timeout_at(deadline, socket.recv_from(&mut buffer)).await;
    let (length, source) = receive_result.context("固定DNS查询超时")??;
    if source != server {
        bail!("固定DNS响应来源与服务器不一致");
    }
    buffer.truncate(length);
    Ok(buffer)
}
