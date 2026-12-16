use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use dnsbox::{Class as WireClass, Flags, MessageBuilder, NameBuf, Rtype};
use futures_util::future::BoxFuture;
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::Context as SsContext;
use shadowsocks::relay::udprelay::ProxySocket;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, Instant};
use vague_platform::socket_process::LocalUdpEndpoints;

use super::forward::dispatch_datagram;
use super::logical::UdpFlows;
use super::reject::classify_udp_path;
use super::{
    SendFuture, UdpFlowEvent, UdpFlowObserver, UdpFlowOperations, UdpFlowPath, UdpFlowSender,
    core_unavailable_error, lock, mapping_error,
};
use crate::dns::FakeIpManager;
use crate::inbound::tun::TunFlowDecision;
use crate::outbound::{DirectOutbound, OutboundError, OutboundTarget, OutboundUdpSession, SsOutbound};
use crate::probe::{LowSpeedConfig, ProbeConfig, ProbeDetector, TempProbeCoordinator};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::{DomainResolver, IpFamily, MatchSource, ResolveFuture, RouteAction, RouteDecision, RoutingMode, TrackPolicy};
use crate::tracker::{CloseCallback, ConnectionGuard, ConnectionTracker, NetworkType};
use crate::{TunSessionContext, TunSessionId};

pub const SERVER_PSK: &str = "EREREREREREREREREREREQ==";
pub const USER_A_PSK: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
pub const USER_B_PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SentDatagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
}

pub struct MemorySender {
    pub sent: mpsc::UnboundedSender<SentDatagram>,
}

impl UdpFlowSender for MemorySender {
    fn send_to<'a>(
        &'a self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &'a [u8],
    ) -> SendFuture<'a> {
        let _ = self.sent.send(SentDatagram {
            source,
            destination,
            payload: payload.to_vec(),
        });
        Box::pin(async move { Ok(()) })
    }
}

pub struct StubResolver;

impl DomainResolver for StubResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        Box::pin(async move { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

pub struct StubUdpOps {
    pub decisions: Mutex<HashMap<SocketAddr, TunFlowDecision>>,
    pub fake_ips: Arc<FakeIpManager>,
    pub tracker: Arc<ConnectionTracker>,
    pub ss_outbound: Option<SsOutbound>,
    pub probe_detector: Option<Arc<ProbeDetector>>,
    pub temp_probe: Option<Arc<TempProbeCoordinator>>,
    pub routing_mode: Mutex<RoutingMode>,
    pub dns_calls: AtomicUsize,
    pub real_dns_calls: AtomicUsize,
    pub local_udp_endpoints: Mutex<Option<io::Result<LocalUdpEndpoints>>>,
}

impl StubUdpOps {
    pub fn new(
        decisions: impl IntoIterator<Item = TunFlowDecision>,
        fake_ips: Arc<FakeIpManager>,
        tracker: Arc<ConnectionTracker>,
        ss_outbound: Option<SsOutbound>,
    ) -> Self {
        let map = decisions.into_iter().map(|d| (d.original.destination, d)).collect();
        Self {
            decisions: Mutex::new(map),
            fake_ips,
            tracker,
            ss_outbound,
            probe_detector: None,
            temp_probe: None,
            routing_mode: Mutex::new(RoutingMode::Rule),
            dns_calls: AtomicUsize::new(0),
            real_dns_calls: AtomicUsize::new(0),
            local_udp_endpoints: Mutex::new(None),
        }
    }

    pub fn with_probe(mut self, detector: Arc<ProbeDetector>, mode: RoutingMode) -> Self {
        self.probe_detector = Some(detector);
        *lock(&self.routing_mode) = mode;
        self
    }

    pub fn with_temp_probe(mut self, temp_probe: Arc<TempProbeCoordinator>) -> Self {
        self.temp_probe = Some(temp_probe);
        self
    }

    pub fn set_local_udp_endpoints(&self, result: io::Result<LocalUdpEndpoints>) {
        *lock(&self.local_udp_endpoints) = Some(result);
    }
}

impl UdpFlowOperations for StubUdpOps {
    fn resolve<'a>(
        &'a self,
        endpoints: FlowEndpoints,
        _udp_payload: &'a [u8],
        deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>> {
        let existing = lock(&self.decisions).get(&endpoints.destination).cloned();
        Box::pin(async move {
            Ok(existing.unwrap_or_else(|| TunFlowDecision {
                original: endpoints,
                target: OutboundTarget::Ip(endpoints.destination),
                fake_ip: None,
                process: None,
                decision: RouteDecision {
                    source: MatchSource::Rule,
                    action: RouteAction::Direct,
                    rule_type: "MATCH".to_owned(),
                    rule_payload: String::new(),
                    outbound: "DIRECT".to_owned(),
                    resolved_ips: vec![endpoints.destination.ip()],
                    track_policy: TrackPolicy::Tracked,
                },
                deadline,
            }))
        })
    }

    fn open_udp<'a>(
        &'a self,
        action: &'a RouteAction,
    ) -> BoxFuture<'a, Result<OutboundUdpSession, OutboundError>> {
        Box::pin(async move {
            match action {
                RouteAction::Direct => Ok(OutboundUdpSession::Direct(
                    DirectOutbound::system(Arc::new(StubResolver)).open_udp(),
                )),
                RouteAction::Proxy(target_name) => {
                    let ss = self
                        .ss_outbound
                        .as_ref()
                        .ok_or_else(|| OutboundError::Io(io::Error::other("缺少 SS 出站")))?;
                    ss.open_udp(target_name).await.map(OutboundUdpSession::Ss)
                }
                RouteAction::Reject => Err(OutboundError::Rejected),
                RouteAction::RejectDrop => Err(OutboundError::Dropped),
            }
        })
    }

    fn direct_interface_index(&self, _decision: &TunFlowDecision) -> u32 {
        7
    }

    fn proxy_endpoint(&self) -> io::Result<SocketAddr> {
        self.ss_outbound
            .as_ref()
            .map(|ss| ss.config().endpoint())
            .ok_or_else(core_unavailable_error)
    }

    fn check_fake_mapping(&self, fake_ip: IpAddr, domain: &str) -> io::Result<()> {
        let current = self.fake_ips.get_domain(fake_ip).map_err(|_| mapping_error())?;
        if current != domain {
            return Err(mapping_error());
        }
        Ok(())
    }

    fn resolve_fake_ips<'a>(
        &'a self,
        _domain: &'a str,
        _ipv4: bool,
        _deadline: Instant,
        _session_id: TunSessionId,
    ) -> BoxFuture<'a, Vec<IpAddr>> {
        Box::pin(async move { vec![IpAddr::V4(Ipv4Addr::LOCALHOST)] })
    }

    fn dns_query_wire<'a>(
        &'a self,
        wire: &'a [u8],
        _session_id: TunSessionId,
        real: bool,
    ) -> BoxFuture<'a, io::Result<Vec<u8>>> {
        if real {
            self.real_dns_calls.fetch_add(1, Ordering::Relaxed);
        } else {
            self.dns_calls.fetch_add(1, Ordering::Relaxed);
        }
        let wire = wire.to_vec();
        Box::pin(async move { Ok(wire) })
    }

    fn register_connection(
        &self,
        decision: &TunFlowDecision,
        close_cb: Option<CloseCallback>,
    ) -> ConnectionGuard {
        self.tracker.register(decision.connection_meta(NetworkType::Udp), close_cb)
    }

    fn list_local_udp_endpoints(&self) -> BoxFuture<'_, io::Result<LocalUdpEndpoints>> {
        let result = match lock(&self.local_udp_endpoints).as_ref() {
            Some(Ok(endpoints)) => Ok(endpoints.clone()),
            Some(Err(error)) => Err(io::Error::new(error.kind(), error.to_string())),
            None => Err(io::Error::new(io::ErrorKind::Unsupported, "桩件未启用端点表")),
        };
        Box::pin(async move { result })
    }

    fn routing_mode(&self) -> RoutingMode {
        *lock(&self.routing_mode)
    }

    fn probe_detector(&self) -> Option<Arc<ProbeDetector>> {
        self.probe_detector.clone()
    }

    fn temp_probe(&self) -> Option<Arc<TempProbeCoordinator>> {
        self.temp_probe.clone()
    }
}

pub fn direct_decision(source: SocketAddr, dst: SocketAddr, excluded: bool) -> TunFlowDecision {
    TunFlowDecision {
        original: FlowEndpoints::from_udp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: None,
        decision: RouteDecision {
            source: if excluded { MatchSource::TunProcessExclusion } else { MatchSource::Rule },
            action: RouteAction::Direct,
            rule_type: if excluded { "TUN-EXCLUDE-PROCESS" } else { "MATCH" }.to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
            resolved_ips: vec![dst.ip()],
            track_policy: if excluded { TrackPolicy::Untracked } else { TrackPolicy::Tracked },
        },
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

pub fn proxy_decision(source: SocketAddr, dst: SocketAddr, target_name: &str) -> TunFlowDecision {
    TunFlowDecision {
        original: FlowEndpoints::from_udp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: None,
        decision: RouteDecision {
            source: MatchSource::Rule,
            action: RouteAction::Proxy(target_name.to_owned()),
            rule_type: "IP-CIDR".to_owned(),
            rule_payload: dst.ip().to_string(),
            outbound: target_name.to_owned(),
            resolved_ips: Vec::new(),
            track_policy: TrackPolicy::Tracked,
        },
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

pub fn reject_decision(source: SocketAddr, dst: SocketAddr, drop_mode: bool) -> TunFlowDecision {
    TunFlowDecision {
        original: FlowEndpoints::from_udp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: None,
        decision: RouteDecision {
            source: MatchSource::Rule,
            action: if drop_mode { RouteAction::RejectDrop } else { RouteAction::Reject },
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "REJECT".to_owned(),
            resolved_ips: Vec::new(),
            track_policy: TrackPolicy::Untracked,
        },
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

pub fn test_session() -> (watch::Sender<bool>, TunSessionContext) {
    let (stop, rx) = watch::channel(false);
    (stop, TunSessionContext::new(TunSessionId::test_id(99), rx))
}

pub async fn send_packet(
    flows: &Arc<Mutex<UdpFlows>>,
    ops: &Arc<StubUdpOps>,
    decision: &TunFlowDecision,
    payload: &[u8],
) -> io::Result<()> {
    let path = classify_udp_path(decision, decision.original.destination, payload);
    if matches!(path, UdpFlowPath::Rejected | UdpFlowPath::Dropped | UdpFlowPath::Dns) {
        return Ok(());
    }
    let session = lock(flows).session.clone();
    dispatch_datagram(flows, ops.as_ref(), &session, decision, path, payload).await
}

pub async fn start_multi_user_ss_udp_server() -> (
    SocketAddr,
    Vec<u8>,
    Vec<u8>,
    Arc<Mutex<Vec<Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    let ctx = SsContext::new_shared(ServerType::Server);
    let mut cfg = ServerConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SERVER_PSK,
        shadowsocks::crypto::CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
    )
    .unwrap();
    let mut um = ServerUserManager::new();
    let u_a = ServerUser::with_encoded_key("GroupA", USER_A_PSK).unwrap();
    let u_b = ServerUser::with_encoded_key("NodeB", USER_B_PSK).unwrap();
    let (key_a, key_b) = (u_a.key().to_vec(), u_b.key().to_vec());
    um.add_user(u_a);
    um.add_user(u_b);
    cfg.set_user_manager(um);

    let sock = ProxySocket::bind(ctx, &cfg).await.unwrap();
    let endpoint = sock.local_addr().unwrap();
    let seen_keys = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_keys);
    let task = tokio::spawn(async move {
        let (mut buf, mut seq) = (vec![0_u8; 65_536], 0_u64);
        while let Ok((len, peer, target, _, control)) = sock.recv_from_with_ctrl(&mut buf).await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..len]);
            let mut c = UdpSocketControlData::default();
            c.server_session_id = 77;
            c.packet_id = seq;
            seq = seq.saturating_add(1);
            if let Some(ctrl) = control {
                if let Some(ref u) = ctrl.user {
                    seen_bg.lock().unwrap().push(u.key().to_vec());
                }
                c.user = ctrl.user;
                c.client_session_id = ctrl.client_session_id;
            }
            let _ = sock.send_to_with_ctrl(peer, &target, &c, &reply).await;
        }
    });
    (endpoint, key_a, key_b, seen_keys, task)
}

pub fn sample_quic_initial_datagram() -> Vec<u8> {
    let mut pkt = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08];
    pkt.extend_from_slice(&[0x11; 8]);
    pkt.push(0x04);
    pkt.extend_from_slice(&[0x22; 4]);
    pkt.push(0x00);
    pkt.push(0x20);
    pkt.extend_from_slice(&[0xaa; 32]);
    pkt
}

pub fn sample_dns_query_datagram() -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(0x4321);
    builder.set_flags(Flags::default().with_rd(true));
    builder.push_question(NameBuf::from_str("example.com.").unwrap(), Rtype::A, WireClass::IN).unwrap();
    builder.finish()
}

pub fn encode_ipv4_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
    let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src, dst) else {
        panic!("仅支持 IPv4 测试辅助");
    };
    let mut buf = vec![0_u8; 20 + 8 + payload.len()];
    Ipv4Repr {
        src_addr: *src_v4.ip(),
        dst_addr: *dst_v4.ip(),
        next_header: IpProtocol::Udp,
        payload_len: 8 + payload.len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut buf), &ChecksumCapabilities::default());
    UdpRepr { src_port: src_v4.port(), dst_port: dst_v4.port() }.emit(
        &mut UdpPacket::new_unchecked(&mut buf[20..]),
        &IpAddress::Ipv4(*src_v4.ip()),
        &IpAddress::Ipv4(*dst_v4.ip()),
        payload.len(),
        |s| s.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    buf
}

pub fn quic_probe_cfg(connect_timeout_seconds: u32, low_speed_enabled: bool) -> ProbeConfig {
    ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds,
        low_speed: LowSpeedConfig {
            enabled: low_speed_enabled,
            window_seconds: 3,
            direct_kb_per_second: 50,
            proxy_kb_per_second: 500,
        },
        skip_list: Vec::new(),
    }
}

pub struct CollectObserver(pub Mutex<Vec<UdpFlowEvent>>);

impl UdpFlowObserver for CollectObserver {
    fn observe(&self, event: UdpFlowEvent) {
        lock(&self.0).push(event);
    }
}
