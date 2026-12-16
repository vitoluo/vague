use std::io;

use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::route::RouteMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use route_manager::Route;

const NETLINK_HEADER_LENGTH: usize = 16;

pub(super) fn list_routes() -> io::Result<Vec<Route>> {
    let socket = route_socket()?;
    list_routes_with(|family| list_family(&socket, family))
}

fn list_routes_with<F>(mut read_family: F) -> io::Result<Vec<Route>>
where
    F: FnMut(AddressFamily) -> io::Result<Vec<Route>>,
{
    let mut routes = read_family(AddressFamily::Inet)?;
    routes.extend(read_family(AddressFamily::Inet6)?);
    Ok(routes)
}

fn route_socket() -> io::Result<Socket> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

fn list_family(socket: &Socket, family: AddressFamily) -> io::Result<Vec<Route>> {
    let request = list_route_request(family);
    let sent = socket.send(&request, 0)?;
    if sent != request.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Linux 路由 dump 请求未完整发送",
        ));
    }

    collect_family_routes(family, || socket.recv_from_full().map(|(buffer, _)| buffer))
}

fn collect_family_routes<F>(family: AddressFamily, mut receive: F) -> io::Result<Vec<Route>>
where
    F: FnMut() -> io::Result<Vec<u8>>,
{
    let mut routes = Vec::new();
    loop {
        let buffer = receive()?;
        if parse_route_messages(&buffer, family, &mut routes)? {
            return Ok(routes);
        }
    }
}

fn list_route_request(family: AddressFamily) -> Vec<u8> {
    // 沿用 route_manager 的 GETROUTE dump 消息格式，不增加目标或路由表过滤。
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;

    let mut route = RouteMessage::default();
    route.header.address_family = family;

    let mut message = NetlinkMessage::new(
        header,
        NetlinkPayload::from(RouteNetlinkMessage::GetRoute(route)),
    );
    message.finalize();

    let mut buffer = vec![0; message.header.length as usize];
    message.serialize(&mut buffer);
    buffer
}

fn parse_route_messages(
    buffer: &[u8],
    family: AddressFamily,
    routes: &mut Vec<Route>,
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buffer.len() {
        let remaining = &buffer[offset..];
        if remaining.len() < NETLINK_HEADER_LENGTH {
            return Err(invalid_dump("Linux 路由 dump 消息头不完整"));
        }

        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(remaining)
            .map_err(|error| io::Error::other(format!("解析 Linux 路由报文失败：{error:?}")))?;
        let message_length = message.header.length as usize;
        if message_length < NETLINK_HEADER_LENGTH || message_length > remaining.len() {
            return Err(invalid_dump("Linux 路由 dump 消息长度无效"));
        }
        if message.header.sequence_number != 0 {
            return Err(invalid_dump("Linux 路由 dump 响应序列号不匹配"));
        }
        if message.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::other(format!(
                "Linux {:?} 路由 dump 被内核标记为中断",
                family
            )));
        }

        let mut done = false;
        match message.payload {
            NetlinkPayload::Done(done_message) => {
                if done_message.code != 0 {
                    return Err(io::Error::other(format!(
                        "Linux {:?} 路由 dump 失败，内核状态码：{}",
                        family, done_message.code
                    )));
                }
                done = true;
            }
            NetlinkPayload::Error(error) => {
                if error.code.is_some() {
                    return Err(error.to_io());
                }
            }
            NetlinkPayload::Overrun(_) => {
                return Err(io::Error::other("Linux 路由 dump 数据溢出"));
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                // 只保留 NewRoute，并复用 route_manager 对 Route 字段的原版映射。
                routes.push(Route::try_from(route)?);
            }
            NetlinkPayload::InnerMessage(_) | NetlinkPayload::Noop => {}
            _ => {}
        }

        if done {
            if message_length != remaining.len() {
                return Err(invalid_dump("Linux 路由 dump 完成消息后仍有未处理数据"));
            }
            return Ok(true);
        }

        let aligned_length = message_length.saturating_add(3) & !3;
        if aligned_length > remaining.len() {
            if message_length == remaining.len() {
                return Ok(false);
            }
            return Err(invalid_dump("Linux 路由 dump 消息对齐长度无效"));
        }
        offset += aligned_length;
    }
    Ok(false)
}

fn invalid_dump(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
#[path = "linux_test.rs"]
mod tests;
