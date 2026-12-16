use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::{Context as SsContext, SharedContext},
    crypto::CipherKind,
    relay::{
        Address,
        tcprelay::ProxyServerStream,
        udprelay::{ProxySocket, options::UdpSocketControlData},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};
use vague_core::{
    dns::{DnsResolver, FakeIpManager},
    pipeline::CorePipeline,
    routing::{
        ActiveRouteTable, DomainResolver, IpFamily, ResolveFuture, RoutingEngine, RoutingMode,
        RoutingPaths, TunExclusions, process_lookup::ProcessLookupCoordinator,
    },
    tracker::ConnectionTracker,
    SsProxyConfig,
};

pub const SERVER_PSK: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
pub const GROUP_A_PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
pub const NODE_B_PSK: &str = "AgICAgICAgICAgICAgICAg==";

pub fn temp_dir(prefix: &str) -> PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "vague-traffic-pipeline-{prefix}-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct MapResolver {
    hosts: HashMap<String, IpAddr>,
}

impl DomainResolver for MapResolver {
    fn resolve(&self, domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let domain = domain.to_owned();
        let result = self.hosts.get(&domain.to_ascii_lowercase()).copied();
        Box::pin(async move {
            match result {
                Some(ip) => Ok(vec![ip]),
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("测试解析器未配置域名：{domain}"),
                )
                .into()),
            }
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedSsFlow {
    pub user: String,
    pub target: String,
}

pub struct MockSsServer {
    pub endpoint: SocketAddr,
    pub tcp_observations: Arc<Mutex<Vec<ObservedSsFlow>>>,
    pub udp_observations: Arc<Mutex<Vec<ObservedSsFlow>>>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

fn build_ss_user_manager() -> ServerUserManager {
    let mut mgr = ServerUserManager::new();
    mgr.add_user(ServerUser::with_encoded_key("GroupA", GROUP_A_PSK).unwrap());
    mgr.add_user(ServerUser::with_encoded_key("NodeB", NODE_B_PSK).unwrap());
    mgr
}

fn identify_user_key(key: Option<&[u8]>, key_a: &[u8], key_b: &[u8]) -> String {
    match key {
        Some(bytes) if bytes == key_a => "GroupA".to_owned(),
        Some(bytes) if bytes == key_b => "NodeB".to_owned(),
        _ => "Unknown".to_owned(),
    }
}

async fn bind_dual_ss_socket(
    server_ctx: &SharedContext,
) -> (TcpListener, SocketAddr, ServerConfig, ProxySocket<shadowsocks::net::UdpSocket>) {
    for _ in 0..16 {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = tcp_listener.local_addr().unwrap();
        let mut server_cfg =
            ServerConfig::new(endpoint, SERVER_PSK.to_owned(), CipherKind::AEAD2022_BLAKE3_AES_128_GCM)
                .unwrap();
        server_cfg.set_user_manager(build_ss_user_manager());
        if let Ok(udp_socket) = ProxySocket::bind(server_ctx.clone(), &server_cfg).await {
            return (tcp_listener, endpoint, server_cfg, udp_socket);
        }
    }
    panic!("无法分配同端口 SS2022 TCP/UDP 测试桩");
}

async fn run_mock_ss_udp_loop(
    udp_socket: ProxySocket<shadowsocks::net::UdpSocket>,
    mut udp_shutdown: watch::Receiver<bool>,
    udp_obs: Arc<Mutex<Vec<ObservedSsFlow>>>,
    key_a: Vec<u8>,
    key_b: Vec<u8>,
) {
    let mut buf = vec![0_u8; 65_535];
    let mut packet_id = 0_u64;
    loop {
        tokio::select! {
            biased;
            _ = udp_shutdown.changed() => break,
            received = udp_socket.recv_from_with_ctrl(&mut buf) => {
                let Ok((len, peer, addr, _, Some(ctrl))) = received else { continue; };
                let user = identify_user_key(ctrl.user.as_ref().map(|u| u.key()), &key_a, &key_b);
                let target = match &addr {
                    Address::DomainNameAddress(host, port) => format!("{host}:{port}"),
                    Address::SocketAddress(sa) => sa.to_string(),
                };
                udp_obs.lock().unwrap().push(ObservedSsFlow { user: user.clone(), target: target.clone() });
                let reply = format!("ss-udp:{user}:{target}:{}", String::from_utf8_lossy(&buf[..len])).into_bytes();
                let mut reply_ctrl = UdpSocketControlData::default();
                reply_ctrl.server_session_id = 77;
                reply_ctrl.client_session_id = ctrl.client_session_id;
                reply_ctrl.packet_id = packet_id;
                reply_ctrl.user = ctrl.user.clone();
                packet_id = packet_id.wrapping_add(1);
                let _ = udp_socket.send_to_with_ctrl(peer, &addr, &reply_ctrl, &reply).await;
            }
        }
    }
}

async fn handle_mock_ss_tcp_conn(
    mut stream: ProxyServerStream<TcpStream>,
    obs: Arc<Mutex<Vec<ObservedSsFlow>>>,
    key_a: Vec<u8>,
    key_b: Vec<u8>,
) {
    let Ok(target_addr) = stream.handshake().await else { return; };
    let user = identify_user_key(stream.user_key(), &key_a, &key_b);
    let target = match &target_addr {
        Address::DomainNameAddress(host, port) => format!("{host}:{port}"),
        Address::SocketAddress(sa) => sa.to_string(),
    };
    obs.lock().unwrap().push(ObservedSsFlow { user: user.clone(), target: target.clone() });
    if target.starts_with("hold-") {
        let mut first = [0_u8; 8];
        if stream.read_exact(&mut first).await.is_err() { return; }
        let _ = stream.write_all(b"hold-ack").await;
        let _ = stream.flush().await;
        let mut sink = [0_u8; 256];
        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
        return;
    }
    let req_bytes = read_mock_ss_request(&mut stream).await;
    let req = String::from_utf8_lossy(&req_bytes);
    let body = format!("ss-tcp:{user}:{target}:{req}");
    if req.starts_with("GET ") || req.starts_with("POST ") {
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let _ = stream.write_all(resp.as_bytes()).await;
    } else {
        let _ = stream.write_all(body.as_bytes()).await;
    }
    let _ = stream.shutdown().await;
}

async fn read_mock_ss_request(stream: &mut ProxyServerStream<TcpStream>) -> Vec<u8> {
    let (mut req_bytes, mut buf) = (Vec::new(), vec![0_u8; 4096]);
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                req_bytes.extend_from_slice(&buf[..n]);
                if req_bytes.starts_with(b"GET ") || req_bytes.starts_with(b"POST ") {
                    if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                } else if req_bytes.contains(&b'\n') {
                    break;
                }
            }
            _ => break,
        }
    }
    req_bytes
}

impl MockSsServer {
    pub async fn start() -> Self {
        let server_ctx = SsContext::new_shared(ServerType::Server);
        let key_a = ServerUser::with_encoded_key("GroupA", GROUP_A_PSK).unwrap().key().to_vec();
        let key_b = ServerUser::with_encoded_key("NodeB", NODE_B_PSK).unwrap().key().to_vec();
        let user_mgr = Arc::new(build_ss_user_manager());
        let (tcp_listener, endpoint, server_cfg, udp_socket) = bind_dual_ss_socket(&server_ctx).await;

        let tcp_observations = Arc::new(Mutex::new(Vec::new()));
        let udp_observations = Arc::new(Mutex::new(Vec::new()));
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let (tcp_obs_bg, udp_obs_bg) = (Arc::clone(&tcp_observations), Arc::clone(&udp_observations));
        let (cipher, server_key) = (server_cfg.method(), server_cfg.key().to_vec());
        let udp_shutdown = shutdown.subscribe();

        let task = tokio::spawn(async move {
            let udp_task = tokio::spawn(run_mock_ss_udp_loop(udp_socket, udp_shutdown, udp_obs_bg, key_a.clone(), key_b.clone()));
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    accepted = tcp_listener.accept() => {
                        let Ok((socket, _)) = accepted else { break; };
                        let stream = ProxyServerStream::from_stream_with_user_manager(
                            server_ctx.clone(), socket, cipher, &server_key, Some(Arc::clone(&user_mgr)),
                        );
                        tokio::spawn(handle_mock_ss_tcp_conn(stream, Arc::clone(&tcp_obs_bg), key_a.clone(), key_b.clone()));
                    }
                }
            }
            let _ = udp_task.await;
        });
        Self { endpoint, tcp_observations, udp_observations, shutdown, task }
    }

    pub fn ss_count(&self) -> usize {
        self.tcp_observations.lock().unwrap().len() + self.udp_observations.lock().unwrap().len()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

pub fn build_pipeline(
    dir: &Path,
    rule_yaml: &str,
    mode: RoutingMode,
    ss_endpoint: SocketAddr,
    hosts: HashMap<String, IpAddr>,
) -> CorePipeline {
    let paths = RoutingPaths::from_data_dir(dir);
    std::fs::write(&paths.rule_yaml, rule_yaml).unwrap();
    let active_routes = ActiveRouteTable::new();
    let fake_ips = Arc::new(FakeIpManager::default());
    let dns = Arc::new(DnsResolver::with_active_routes(Arc::clone(&fake_ips), active_routes.clone()));
    let resolver: Arc<dyn DomainResolver> = Arc::new(MapResolver { hosts });
    let routing = RoutingEngine::new(paths, mode, TunExclusions::default(), Some(Arc::clone(&resolver)));
    let pipeline = CorePipeline::with_components(
        routing, active_routes, fake_ips, dns, resolver,
        ProcessLookupCoordinator::new(), Arc::new(ConnectionTracker::new()),
    );
    let ss_cfg = SsProxyConfig::with_user_psks(
        ss_endpoint, SERVER_PSK, [("GroupA".to_owned(), GROUP_A_PSK.to_owned()), ("NodeB".to_owned(), NODE_B_PSK.to_owned())],
    );
    let _ = pipeline.update_ss_proxy(ss_cfg).unwrap();
    pipeline
}

pub async fn start_direct_tcp_server() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break; };
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut buf = vec![0_u8; 4096];
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("GET ") {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ndirect-http";
                            let _ = socket.write_all(resp.as_bytes()).await;
                        } else {
                            let _ = socket.write_all(format!("direct-tcp:{req}").as_bytes()).await;
                        }
                        let _ = socket.shutdown().await;
                    });
                }
            }
        }
    });
    (addr, hits, shutdown)
}

pub async fn start_direct_udp_server() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut buf = vec![0_u8; 4096];
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                recv = socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = recv else { break; };
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                    let mut reply = b"direct-udp:".to_vec();
                    reply.extend_from_slice(&buf[..len]);
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        }
    });
    (addr, hits, shutdown)
}

pub async fn read_http_response(stream: &mut TcpStream) -> io::Result<String> {
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub async fn read_connect_status(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "CONNECT 响应未到达"));
        }
        buf.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
