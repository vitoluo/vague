mod device;
mod flow_runtime;
mod flow_tcp;
mod flow_udp;
mod tcp;
mod udp;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
#[cfg(windows)]
use md5::{Digest, Md5};
use netstack_smoltcp::{Runner, stack::StackBuilder};
#[cfg(windows)]
use route_manager::{Route, RouteManager};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    Icmpv4DstUnreachable, Icmpv4Message, Icmpv4Packet, Icmpv6DstUnreachable, Icmpv6Message,
    Icmpv6Packet, IpAddress, IpProtocol, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    UdpPacket, UdpRepr,
};
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use tokio::sync::{mpsc, watch};
use tun_rs::AsyncDevice;

use crate::platform;

pub use device::TunDevice;
pub use flow_runtime::{
    TunCoreFlowControl, run_tun_flows_with_core_control, run_tun_flows_with_core_control_and_icmp,
};
pub use flow_tcp::{TcpCloseReason, TcpFlowPath, TcpFlowReport, forward_tcp};
pub use flow_udp::{
    LogicalTargetKey, UdpAssociationKind, UdpAssociationSummary, UdpCloseReason, UdpFlowDirection,
    UdpFlowEvent, UdpFlowObserver, UdpFlowPath, UdpOutboundKey,
};
pub use tcp::{TcpStack, TcpStream};
pub use udp::{UdpDatagram, UdpReceiver, UdpSender, UdpStack};

const MAX_PACKET_LENGTH: usize = 65_575;
const WINDOWS_MAX_PACKET_LENGTH: usize = 65_535;
const SEND_RETRY_DELAY: Duration = Duration::from_millis(2);
const TUN_IPV6_ADDRESS: Ipv6Addr = Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1);
#[cfg(windows)]
const TUN_IPV4_DNS_ENDPOINT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TUN_IPV6_DNS_ENDPOINT: Ipv6Addr = Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 2);

pub(super) fn is_tun_dns_endpoint(destination: SocketAddr) -> bool {
    destination.port() == 53
        && (destination.ip() == IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))
            || destination.ip() == IpAddr::V6(TUN_IPV6_DNS_ENDPOINT))
}

pub struct NetstackParts {
    pub stack: netstack_smoltcp::stack::Stack,
    pub runner: Runner,
    pub tcp: TcpStack,
    pub udp: UdpStack,
}

/// 使用设备的实际 MTU 创建官方 netstack，并保留其默认内部通道。
pub fn build_netstack(mtu: u16) -> io::Result<NetstackParts> {
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(usize::from(mtu))
        .build()?;

    Ok(NetstackParts {
        stack,
        runner: runner.ok_or_else(|| io::Error::other("官方 netstack 未创建 TCP 驱动"))?,
        tcp: TcpStack::new(
            tcp.ok_or_else(|| io::Error::other("官方 netstack 未创建 TCP listener"))?,
        ),
        udp: UdpStack::new(udp.ok_or_else(|| io::Error::other("官方 netstack 未创建 UDP socket"))?),
    })
}

impl TunDevice {
    /// 在设备与官方 netstack 之间双向转发原始 IP 报文。
    pub async fn bridge(
        &self,
        stack: netstack_smoltcp::stack::Stack,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.bridge_with_icmp(stack, shutdown, None, None).await
    }

    /// 在设备与官方 netstack 之间双向转发原始 IP 报文：
    /// - 入向捕获本机回送的 ICMP Port Unreachable，通知 UDP 转发器提前回收会话；
    /// - 出向支持经 `icmp_inject` 旁路直写原始 ICMP 报文至 TUN 设备（绕过 netstack_smoltcp）。
    pub async fn bridge_with_icmp(
        &self,
        stack: netstack_smoltcp::stack::Stack,
        shutdown: watch::Receiver<bool>,
        icmp_unreachable: Option<mpsc::Sender<SocketAddr>>,
        icmp_inject: Option<mpsc::Receiver<Vec<u8>>>,
    ) -> io::Result<()> {
        ensure_bridge_active(&shutdown)?;
        let (mut stack_sink, stack_stream) = stack.split();
        let mut input_shutdown = shutdown.clone();
        let mut recv_buf = vec![0_u8; MAX_PACKET_LENGTH];
        let to_stack = async {
            loop {
                let len = self
                    .recv_packet_with_shutdown(&mut input_shutdown, &mut recv_buf)
                    .await?;
                let packet = &recv_buf[..len];
                if let Some(sender) = &icmp_unreachable
                    && let Some(client_endpoint) = extract_icmp_port_unreachable_udp_client(packet)
                {
                    let _ = sender.try_send(client_endpoint);
                }
                stack_sink.send(packet.to_vec()).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };
        let to_device = run_to_device_loop(stack_stream, icmp_inject, shutdown, self);

        tokio::try_join!(to_stack, to_device)?;
        Ok(())
    }
}

trait TunPacketSender {
    fn send_packet<'a>(
        &'a self,
        packet: &'a [u8],
        shutdown: &'a mut watch::Receiver<bool>,
    ) -> futures_util::future::BoxFuture<'a, io::Result<()>>;
}

impl TunPacketSender for TunDevice {
    fn send_packet<'a>(
        &'a self,
        packet: &'a [u8],
        shutdown: &'a mut watch::Receiver<bool>,
    ) -> futures_util::future::BoxFuture<'a, io::Result<()>> {
        Box::pin(self.send_packet_with_shutdown(packet, shutdown))
    }
}

async fn recv_icmp_inject(rx: &mut Option<mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match rx.as_mut() {
        Some(channel) => channel.recv().await,
        None => std::future::pending().await,
    }
}

async fn run_to_device_loop<S, D>(
    mut stack_stream: S,
    mut icmp_inject: Option<mpsc::Receiver<Vec<u8>>>,
    mut shutdown: watch::Receiver<bool>,
    device: &D,
) -> io::Result<()>
where
    S: futures_util::Stream<Item = io::Result<Vec<u8>>> + Unpin,
    D: TunPacketSender,
{
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                return Err(cancelled_error());
            }
            packet = stack_stream.next() => {
                match packet {
                    Some(packet) => {
                        let packet = packet?;
                        device.send_packet(&packet, &mut shutdown).await?;
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "官方 netstack IP 输出流已关闭",
                        ));
                    }
                }
            }
            injected = recv_icmp_inject(&mut icmp_inject), if icmp_inject.is_some() => {
                match injected {
                    Some(packet) => {
                        if let Err(error) = device.send_packet(&packet, &mut shutdown).await {
                            // 仅停机信号导致的中断需要退出主循环，单包注入写失败仅记日志丢弃。
                            if *shutdown.borrow() {
                                return Err(cancelled_error());
                            }
                            crate::log::debug(format_args!(
                                "TUN ICMP 报文注入写回失败（已丢弃该包，不影响主转发）：{error}"
                            ));
                        }
                    }
                    None => {
                        icmp_inject = None;
                    }
                }
            }
        }
    }
}

fn canonicalize_icmp_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(v6_ip) => SocketAddr::new(IpAddr::V6(v6_ip), v6.port()),
        },
    }
}

fn is_disallowed_icmp_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified(),
    }
}

/// 构造用于 TUN 反向注入的 ICMPv4/ICMPv6 Port Unreachable 原始 IP 报文。
///
/// 内层先基于完整 `udp_payload` 计算合法 IP/UDP 长度与校验和，再截断引用前 `min(64)` 字节载荷；
/// 外层直接使用低级 `Icmpv4Packet` / `Icmpv6Packet` 避免双写内层 IP 头。
pub(crate) fn build_icmp_port_unreachable(
    client_src: SocketAddr,
    server_dst: SocketAddr,
    udp_payload: &[u8],
) -> Option<Vec<u8>> {
    const IPV4_HEADER_LEN: usize = 20;
    const IPV6_HEADER_LEN: usize = 40;
    const UDP_HEADER_LEN: usize = 8;
    const ICMP_HEADER_LEN: usize = 8;
    const MAX_QUOTED_UDP_PAYLOAD: usize = 64;
    const RFC1812_IPV4_MAX_LEN: usize = 576;
    const RFC4443_IPV6_MAX_LEN: usize = 1280;

    let client_src = canonicalize_icmp_addr(client_src);
    let server_dst = canonicalize_icmp_addr(server_dst);

    if client_src.port() == 0 || server_dst.port() == 0 {
        return None;
    }
    if is_disallowed_icmp_ip(client_src.ip()) || is_disallowed_icmp_ip(server_dst.ip()) {
        return None;
    }

    let quoted_payload_len = udp_payload.len().min(MAX_QUOTED_UDP_PAYLOAD);
    let checksum_caps = ChecksumCapabilities::default();

    match (client_src, server_dst) {
        (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) => {
            let inner_udp_len = UDP_HEADER_LEN.checked_add(udp_payload.len())?;
            let inner_total_len = IPV4_HEADER_LEN.checked_add(inner_udp_len)?;
            if inner_total_len > usize::from(u16::MAX) {
                return None;
            }

            // 第一阶段：使用完整载荷 emit 内层 IPv4 + UDP，确保长度字段与校验和均真实合法。
            let mut inner_buf = vec![0_u8; inner_total_len];
            let inner_ip_repr = Ipv4Repr {
                src_addr: *src_v4.ip(),
                dst_addr: *dst_v4.ip(),
                next_header: IpProtocol::Udp,
                payload_len: inner_udp_len,
                hop_limit: 64,
            };
            inner_ip_repr.emit(
                &mut Ipv4Packet::new_unchecked(&mut inner_buf),
                &checksum_caps,
            );
            UdpRepr {
                src_port: src_v4.port(),
                dst_port: dst_v4.port(),
            }
            .emit(
                &mut UdpPacket::new_unchecked(&mut inner_buf[IPV4_HEADER_LEN..]),
                &IpAddress::Ipv4(*src_v4.ip()),
                &IpAddress::Ipv4(*dst_v4.ip()),
                udp_payload.len(),
                |buf| buf.copy_from_slice(udp_payload),
                &checksum_caps,
            );

            // 第二阶段：截取前 20 + 8 + min(64) 字节并经低级 Icmpv4Packet 封装外层报文。
            let quoted_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + quoted_payload_len;
            let quoted = &inner_buf[..quoted_len];
            let icmp_len = ICMP_HEADER_LEN + quoted.len();
            let outer_total_len = IPV4_HEADER_LEN + icmp_len;
            if outer_total_len > RFC1812_IPV4_MAX_LEN {
                return None;
            }

            let mut out = vec![0_u8; outer_total_len];
            Ipv4Repr {
                src_addr: *dst_v4.ip(),
                dst_addr: *src_v4.ip(),
                next_header: IpProtocol::Icmp,
                payload_len: icmp_len,
                hop_limit: 64,
            }
            .emit(&mut Ipv4Packet::new_unchecked(&mut out), &checksum_caps);

            out[IPV4_HEADER_LEN + 4..IPV4_HEADER_LEN + ICMP_HEADER_LEN].fill(0);
            let mut icmp = Icmpv4Packet::new_unchecked(&mut out[IPV4_HEADER_LEN..]);
            icmp.set_msg_type(Icmpv4Message::DstUnreachable);
            icmp.set_msg_code(u8::from(Icmpv4DstUnreachable::PortUnreachable));
            icmp.data_mut().copy_from_slice(quoted);
            icmp.fill_checksum();
            Some(out)
        }
        (SocketAddr::V6(src_v6), SocketAddr::V6(dst_v6)) => {
            let inner_udp_len = UDP_HEADER_LEN.checked_add(udp_payload.len())?;
            if inner_udp_len > usize::from(u16::MAX) {
                return None;
            }
            let inner_total_len = IPV6_HEADER_LEN.checked_add(inner_udp_len)?;

            // 第一阶段：使用完整载荷 emit 内层 IPv6 + UDP，确保 UDP 长度与伪首部校验和合法。
            let mut inner_buf = vec![0_u8; inner_total_len];
            Ipv6Repr {
                src_addr: *src_v6.ip(),
                dst_addr: *dst_v6.ip(),
                next_header: IpProtocol::Udp,
                payload_len: inner_udp_len,
                hop_limit: 64,
            }
            .emit(&mut Ipv6Packet::new_unchecked(&mut inner_buf));
            {
                let mut inner_udp = UdpPacket::new_unchecked(&mut inner_buf[IPV6_HEADER_LEN..]);
                UdpRepr {
                    src_port: src_v6.port(),
                    dst_port: dst_v6.port(),
                }
                .emit(
                    &mut inner_udp,
                    &IpAddress::Ipv6(*src_v6.ip()),
                    &IpAddress::Ipv6(*dst_v6.ip()),
                    udp_payload.len(),
                    |buf| buf.copy_from_slice(udp_payload),
                    &checksum_caps,
                );
                // RFC 8200 Section 8.1: IPv6 UDP 校验和结果为 0x0000 时必须传输为 0xFFFF。
                if inner_udp.checksum() == 0 {
                    inner_udp.set_checksum(0xFFFF);
                }
            }

            // 第二阶段：截取前 40 + 8 + min(64) 字节并经低级 Icmpv6Packet 封装外层报文。
            let quoted_len = IPV6_HEADER_LEN + UDP_HEADER_LEN + quoted_payload_len;
            let quoted = &inner_buf[..quoted_len];
            let icmp_len = ICMP_HEADER_LEN + quoted.len();
            let outer_total_len = IPV6_HEADER_LEN + icmp_len;
            if outer_total_len > RFC4443_IPV6_MAX_LEN {
                return None;
            }

            let mut out = vec![0_u8; outer_total_len];
            Ipv6Repr {
                src_addr: *dst_v6.ip(),
                dst_addr: *src_v6.ip(),
                next_header: IpProtocol::Icmpv6,
                payload_len: icmp_len,
                hop_limit: 64,
            }
            .emit(&mut Ipv6Packet::new_unchecked(&mut out));

            out[IPV6_HEADER_LEN + 4..IPV6_HEADER_LEN + ICMP_HEADER_LEN].fill(0);
            let mut icmp = Icmpv6Packet::new_unchecked(&mut out[IPV6_HEADER_LEN..]);
            icmp.set_msg_type(Icmpv6Message::DstUnreachable);
            icmp.set_msg_code(u8::from(Icmpv6DstUnreachable::PortUnreachable));
            icmp.payload_mut().copy_from_slice(quoted);
            icmp.fill_checksum(dst_v6.ip(), src_v6.ip());
            Some(out)
        }
        _ => None,
    }
}

/// 解析本机因 UDP 端口已关闭而回送给 TUN 的 ICMPv4 Type 3 Code 3 / ICMPv6 Type 1 Code 4 报文，
/// 提取被引用原始下行 UDP 报文的目标（即客户端本地 `(dst_ip, dst_port)`）。
pub(crate) fn extract_icmp_port_unreachable_udp_client(packet: &[u8]) -> Option<SocketAddr> {
    const MIN_IPV4_HEADER_LEN: usize = 20;
    const IPV6_HEADER_LEN: usize = 40;
    const UDP_HEADER_LEN: usize = 8;

    match IpVersion::of_packet(packet).ok()? {
        IpVersion::Ipv4 => {
            let outer = Ipv4Packet::new_checked(packet).ok()?;
            if outer.next_header() != IpProtocol::Icmp {
                return None;
            }
            let icmp = Icmpv4Packet::new_checked(outer.payload()).ok()?;
            if icmp.msg_type() != Icmpv4Message::DstUnreachable
                || icmp.msg_code() != u8::from(Icmpv4DstUnreachable::PortUnreachable)
            {
                return None;
            }
            let quoted = icmp.data();
            if quoted.len() < MIN_IPV4_HEADER_LEN + UDP_HEADER_LEN {
                return None;
            }
            // ICMP 错误报文只保证引用内层 IP 头与前 8 字节载荷，不能使用检查总长度的 new_checked。
            let inner = Ipv4Packet::new_unchecked(quoted);
            let header_len = usize::from(inner.header_len());
            if inner.version() != 4
                || header_len < MIN_IPV4_HEADER_LEN
                || quoted.len() < header_len + UDP_HEADER_LEN
                || inner.next_header() != IpProtocol::Udp
            {
                return None;
            }
            let udp = UdpPacket::new_unchecked(&quoted[header_len..header_len + UDP_HEADER_LEN]);
            Some(SocketAddr::new(
                IpAddr::V4(inner.dst_addr()),
                udp.dst_port(),
            ))
        }
        IpVersion::Ipv6 => {
            let outer = Ipv6Packet::new_checked(packet).ok()?;
            if outer.next_header() != IpProtocol::Icmpv6 {
                return None;
            }
            let icmp = Icmpv6Packet::new_checked(outer.payload()).ok()?;
            if icmp.msg_type() != Icmpv6Message::DstUnreachable
                || icmp.msg_code() != u8::from(Icmpv6DstUnreachable::PortUnreachable)
            {
                return None;
            }
            let quoted = icmp.payload();
            if quoted.len() < IPV6_HEADER_LEN + UDP_HEADER_LEN {
                return None;
            }
            let inner = Ipv6Packet::new_unchecked(quoted);
            if inner.version() != 6 || inner.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_unchecked(
                &quoted[IPV6_HEADER_LEN..IPV6_HEADER_LEN + UDP_HEADER_LEN],
            );
            Some(SocketAddr::new(
                IpAddr::V6(inner.dst_addr()),
                udp.dst_port(),
            ))
        }
    }
}

/// 设备设置使用的旧配置字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunConfig<'a> {
    pub device: &'a str,
    pub mtu: u32,
}

impl TunConfig<'_> {
    fn validate(self) -> io::Result<OwnedTunConfig> {
        let mtu = u16::try_from(self.mtu)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU 超出设备接口范围"))?;
        if mtu < 1280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU 不得小于 IPv6 最小 MTU 1280",
            ));
        }
        Ok(OwnedTunConfig {
            device: self.device.to_string(),
            mtu,
        })
    }
}

#[derive(Debug)]
struct OwnedTunConfig {
    device: String,
    mtu: u16,
}

pub struct PreparedTun {
    config: OwnedTunConfig,
    intent: platform::tun::Intent,
}

#[derive(Debug)]
struct NamedDeviceConflictError(String);

impl std::fmt::Display for NamedDeviceConflictError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "TUN配置名称被同名网卡占用：{}", self.0)
    }
}

impl std::error::Error for NamedDeviceConflictError {}

pub(crate) fn named_device_conflict(error: io::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        NamedDeviceConflictError(error.to_string()),
    )
}

pub fn is_named_device_conflict(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<NamedDeviceConflictError>())
}

pub async fn open(config: TunConfig<'_>) -> io::Result<TunDevice> {
    open_prepared(prepare(config).await?).await
}

pub async fn prepare(config: TunConfig<'_>) -> io::Result<PreparedTun> {
    let config = config.validate()?;
    tokio::task::spawn_blocking(move || prepare_device(config))
        .await
        .map_err(|error| io::Error::other(format!("TUN 设备准备任务失败：{error}")))?
}

pub async fn open_prepared(prepared: PreparedTun) -> io::Result<TunDevice> {
    let parts = tokio::task::spawn_blocking(move || initialize(prepared))
        .await
        .map_err(|error| io::Error::other(format!("TUN 初始化任务失败：{error}")))??;

    Ok(TunDevice::from_parts(parts))
}

struct DeviceParts {
    device: AsyncDevice,
    identity: platform::tun::Identity,
    mtu: u16,
    name: String,
    #[cfg(windows)]
    peer_route: PeerRoute,
    shutdown: watch::Sender<bool>,
}

#[cfg(windows)]
pub(super) struct PeerRoute {
    manager: Option<RouteManager>,
    route: Route,
}

#[cfg(windows)]
impl PeerRoute {
    fn install(if_index: u32) -> io::Result<Self> {
        let route = Route::new(IpAddr::V4(TUN_IPV4_DNS_ENDPOINT), 32).with_if_index(if_index);
        let mut manager = RouteManager::new()?;
        cleanup_peer_routes_with(&mut manager)?;
        manager.add(&route)?;
        crate::log::debug(format_args!(
            "TUN已添加DNS peer主机路由 destination={}/32 interface_index={}",
            TUN_IPV4_DNS_ENDPOINT, if_index,
        ));
        Ok(Self {
            manager: Some(manager),
            route,
        })
    }

    fn remove(&mut self) -> io::Result<()> {
        let Some(manager) = self.manager.as_mut() else {
            return Ok(());
        };
        manager.delete(&self.route)?;
        self.manager.take();
        crate::log::debug(format_args!(
            "TUN已清理DNS peer主机路由 destination={}/32",
            TUN_IPV4_DNS_ENDPOINT,
        ));
        Ok(())
    }
}

#[cfg(windows)]
fn cleanup_peer_routes_with(manager: &mut RouteManager) -> io::Result<()> {
    let route = Route::new(IpAddr::V4(TUN_IPV4_DNS_ENDPOINT), 32);
    for existing in manager.list()?.into_iter().filter(|existing| {
        existing.destination() == route.destination() && existing.prefix() == route.prefix()
    }) {
        manager.delete(&existing)?;
    }
    Ok(())
}

#[cfg(windows)]
impl Drop for PeerRoute {
    fn drop(&mut self) {
        if let Some(manager) = self.manager.as_mut() {
            match manager.delete(&self.route) {
                Ok(()) => crate::log::debug(format_args!(
                    "TUN资源丢弃时已清理DNS peer主机路由 destination={}/32",
                    TUN_IPV4_DNS_ENDPOINT,
                )),
                Err(error) => crate::log::error(format_args!(
                    "TUN资源丢弃时清理DNS peer主机路由失败 destination={}/32 error_kind={:?} raw_os_error={:?}",
                    TUN_IPV4_DNS_ENDPOINT,
                    error.kind(),
                    error.raw_os_error(),
                )),
            }
        }
    }
}

fn prepare_device(config: OwnedTunConfig) -> io::Result<PreparedTun> {
    if !platform::elevation::is_elevated() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "准备 TUN 设备需要提升权限",
        ));
    }

    #[cfg(windows)]
    let (guid, wintun_dll_path) = {
        let path = resolve_wintun_dll_path(&std::env::current_exe()?)?;
        let guid = device_guid(&config.device);
        (Some(guid), Some(path))
    };
    #[cfg(not(windows))]
    let (guid, wintun_dll_path): (Option<u128>, Option<std::path::PathBuf>) = (None, None);
    let intent = platform::tun::prepare(
        &config.device,
        "vague 网络隧道",
        guid,
        wintun_dll_path.as_deref(),
    )?;
    Ok(PreparedTun { config, intent })
}

fn initialize(prepared: PreparedTun) -> io::Result<DeviceParts> {
    if !platform::elevation::is_elevated() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "创建 TUN 设备需要提升权限",
        ));
    }

    initialize_device(prepared)
}

/// 直接应用TUN目标配置；任一步骤失败时由tun-rs句柄释放非持久设备。
fn initialize_device(prepared: PreparedTun) -> io::Result<DeviceParts> {
    let PreparedTun { config, intent } = prepared;
    let device = match platform::tun::create(&intent) {
        Ok(device) => device,
        Err(platform::tun::TunCreateError::NameConflict { error, guid }) => {
            #[cfg(not(windows))]
            let _ = guid;
            #[cfg(windows)]
            crate::log::error(format_args!(
                "Windows TUN 配置名称已被同名网卡占用，无法接管：名称={:?}，冲突网卡GUID={}，原因={error}",
                config.device,
                guid.map(|value| format!("{value:032x}"))
                    .unwrap_or_else(|| "未知".to_owned())
            ));
            #[cfg(not(windows))]
            crate::log::error(format_args!("TUN 设备名称冲突：{error}"));
            return Err(named_device_conflict(error));
        }
        Err(platform::tun::TunCreateError::Io(error)) => {
            #[cfg(windows)]
            crate::log::error(format_args!(
                "创建 Windows TUN 失败，未确认配置名称对应的网卡冲突：名称={:?}，原因={error}",
                config.device
            ));
            #[cfg(not(windows))]
            crate::log::error(format_args!(
                "创建 TUN 失败，未确认配置名称对应的网卡冲突：名称={:?}，原因={error}",
                config.device
            ));
            return Err(error);
        }
    };
    let identity = platform::tun::identity(&device)?;
    #[cfg(target_os = "macos")]
    // macOS utun 使用点到点 peer；指定 .2 与其他平台的 DNS endpoint 一致。
    device.set_network_address(
        Ipv4Addr::new(198, 18, 0, 1),
        30,
        Some(Ipv4Addr::new(198, 18, 0, 2)),
    )?;
    #[cfg(not(target_os = "macos"))]
    device.add_address_v4(Ipv4Addr::new(198, 18, 0, 1), 30)?;
    device.add_address_v6(TUN_IPV6_ADDRESS, 126)?;
    device.set_mtu(config.mtu)?;

    #[cfg(windows)]
    device.set_mtu_v6(config.mtu)?;
    device.enabled(true)?;

    let name = device.name()?;
    #[cfg(windows)]
    let peer_route = PeerRoute::install(identity.if_index)?;

    let (shutdown, _) = watch::channel(false);
    Ok(DeviceParts {
        device,
        identity,
        mtu: config.mtu,
        name,
        #[cfg(windows)]
        peer_route,
        shutdown,
    })
}

pub(crate) fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "TUN 设备操作已取消")
}

fn ensure_bridge_active(shutdown: &watch::Receiver<bool>) -> io::Result<()> {
    if *shutdown.borrow() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn device_guid(name: &str) -> u128 {
    u128::from_be_bytes(Md5::digest(name.as_bytes()).into())
}

#[cfg(windows)]
fn resolve_wintun_dll_path(executable: &Path) -> io::Result<PathBuf> {
    let directory = executable
        .parent()
        .ok_or_else(|| io::Error::other("无法确定当前程序所在目录"))?;
    let path = directory.join("wintun.dll");
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wintun DLL 路径不是绝对路径",
        ))
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
