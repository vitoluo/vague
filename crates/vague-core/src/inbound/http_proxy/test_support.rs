use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use http::header;
use http::{Method, Request};
use http_body_util::Empty;
use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::tcprelay::ProxyServerStream,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

use crate::dns::FakeIpManager;
use crate::pipeline::CorePipeline;
use crate::probe::{LowSpeedRegistration, LowSpeedStartMode, ProbeProtocol, ProbeTarget};
use crate::routing::process_lookup::{ProcessLookupBackend, ProcessLookupCoordinator};
use crate::routing::{
    ActiveRouteTable, DomainResolver, IpFamily, ResolveFuture, RoutingEngine, RoutingMode,
    RoutingPaths, TunExclusions,
};
use crate::tracker::{ConnectionGuard, ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

pub const TEST_SERVER_PSK: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
pub const TEST_USER_PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";

pub fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_http_proxy_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::create_dir_all(dir.join("runtime")).unwrap();
    dir
}

pub struct StubDomainResolver(pub IpAddr);

impl DomainResolver for StubDomainResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let ip = self.0;
        Box::pin(async move { Ok(vec![ip]) })
    }
}

pub struct FailingDomainResolver;

impl DomainResolver for FailingDomainResolver {
    fn resolve(&self, domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let domain = domain.to_owned();
        Box::pin(async move { Err(anyhow!("解析失败：{domain}")) })
    }
}

pub struct CountingProcessBackend {
    pub calls: AtomicUsize,
    pub responses: Mutex<HashMap<SocketQuery, ProcessIdentity>>,
}

impl CountingProcessBackend {
    pub fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responses: Mutex::new(HashMap::new()),
        }
    }
}

impl ProcessLookupBackend for CountingProcessBackend {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let responses = self.responses.lock().unwrap();
        Ok(queries
            .iter()
            .map(|query| responses.get(query).cloned())
            .collect())
    }
}

pub fn build_test_pipeline(
    dir: &Path,
    rules_yaml: &str,
    mode: RoutingMode,
    domain_resolver: Arc<dyn DomainResolver>,
    backend: Option<Arc<CountingProcessBackend>>,
) -> CorePipeline {
    let paths = RoutingPaths::from_data_dir(dir);
    fs::write(&paths.rule_yaml, rules_yaml).unwrap();
    let active_routes = ActiveRouteTable::new();
    let fake_ips = Arc::new(FakeIpManager::default());
    let dns = Arc::new(crate::dns::DnsResolver::with_active_routes(
        Arc::clone(&fake_ips),
        active_routes.clone(),
    ));
    let routing = RoutingEngine::new(
        paths,
        mode,
        TunExclusions::default(),
        Some(Arc::clone(&domain_resolver)),
    );
    let process_lookup = match backend {
        Some(backend) => ProcessLookupCoordinator::with_backend(backend),
        None => ProcessLookupCoordinator::with_backend(Arc::new(CountingProcessBackend::new())),
    };
    CorePipeline::with_components(
        routing,
        active_routes,
        fake_ips,
        dns,
        domain_resolver,
        process_lookup,
        Arc::new(ConnectionTracker::new()),
    )
}

pub fn incoming_request(method: Method, uri: &str, host: &str) -> Request<Empty<bytes::Bytes>> {
    let mut request = Request::new(Empty::<bytes::Bytes>::new());
    *request.method_mut() = method;
    *request.uri_mut() = uri.parse().unwrap();
    request
        .headers_mut()
        .insert(header::HOST, host.parse().unwrap());
    request
}

pub async fn read_http_response(client: &mut TcpStream) -> String {
    let mut reader = BufReader::new(client);
    let mut head = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("读取 HTTP 响应头超时")
            .unwrap();
        assert!(n > 0, "HTTP 响应提前结束：{head}");
        head.push_str(&line);
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = val.trim().parse().unwrap();
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0_u8; content_length];
    timeout(Duration::from_secs(2), reader.read_exact(&mut body))
        .await
        .expect("读取 HTTP 响应体超时")
        .unwrap();
    format!("{head}{}", String::from_utf8_lossy(&body))
}

#[derive(Clone, Copy)]
pub enum ScriptedSsMode {
    EchoOk,
    ZeroByteClose,
    HoldSilent,
}

async fn handle_scripted_ss_conn(
    ctx: shadowsocks::context::SharedContext,
    sock: TcpStream,
    cipher: CipherKind,
    key: Vec<u8>,
    um: Arc<ServerUserManager>,
    mode: Arc<Mutex<ScriptedSsMode>>,
) {
    let mut stream = ProxyServerStream::from_stream_with_user_manager(ctx, sock, cipher, &key, Some(um));
    if stream.handshake().await.is_err() {
        return;
    }
    let current_mode = *mode.lock().unwrap();
    match current_mode {
        ScriptedSsMode::ZeroByteClose => {
            let mut tmp = [0_u8; 64];
            let _ = stream.read(&mut tmp).await;
        }
        ScriptedSsMode::HoldSilent => tokio::time::sleep(Duration::from_secs(10)).await,
        ScriptedSsMode::EchoOk => {
            let mut tmp = [0_u8; 256];
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            let _ = stream.write_all(&tmp[..n]).await;
            let _ = stream.shutdown().await;
        }
    }
}

pub async fn start_scripted_ss_tcp_server() -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<ScriptedSsMode>>,
) {
    let ctx = SsContext::new_shared(ServerType::Server);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut cfg = ServerConfig::new(endpoint, TEST_SERVER_PSK.to_owned(), CipherKind::AEAD2022_BLAKE3_AES_128_GCM).unwrap();
    let mut um = ServerUserManager::new();
    um.add_user(ServerUser::with_encoded_key("__vague_probe__", TEST_USER_PSK).unwrap());
    cfg.set_user_manager(um);
    let um = Arc::new(cfg.user_manager().unwrap().clone());
    let cipher = cfg.method();
    let key = cfg.key().to_vec();
    let mode = Arc::new(Mutex::new(ScriptedSsMode::EchoOk));
    let mode_bg = Arc::clone(&mode);

    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(handle_scripted_ss_conn(
                ctx.clone(),
                sock,
                cipher,
                key.clone(),
                Arc::clone(&um),
                Arc::clone(&mode_bg),
            ));
        }
    });
    (endpoint, task, mode)
}

pub fn setup_deferred_http_probe(tag: &str) -> (PathBuf, CorePipeline, ConnectionGuard) {
    let dir = temp_data_dir(tag);
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 3\nlow_speed:\n  enabled: true\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n",
    )
    .unwrap();
    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let guard = pipeline.tracker().register(
        ConnectionMeta {
            inbound_type: InboundType::Http,
            network: NetworkType::Tcp,
            host: "ka.example".to_owned(),
            destination_ip: None,
            destination_port: 80,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 50001,
            process_name: None,
            process_path: None,
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
        },
        None,
    );
    pipeline.probe().register_low_speed(
        guard.id(),
        LowSpeedRegistration {
            target: ProbeTarget::Domain("ka.example".to_owned()),
            protocol: ProbeProtocol::Tcp,
            inbound: InboundType::Http,
            flow_id: None,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 50001,
            destination_port: 80,
        },
        guard.counter(),
        LowSpeedStartMode::Deferred,
    );
    (dir, pipeline, guard)
}
