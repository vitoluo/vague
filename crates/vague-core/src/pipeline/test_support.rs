use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{Address, tcprelay::ProxyServerStream},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

use super::CorePipeline;
use crate::dns::{DnsResolver, FakeIpManager};
use crate::routing::process_lookup::{ProcessLookupBackend, ProcessLookupCoordinator};
use crate::routing::{
    ActiveRouteTable, DomainResolver, IpFamily, MatchSource, ResolveFuture, RouteAction,
    RouteDecision, RoutingEngine, RoutingMode, RoutingPaths, TrackPolicy, TunExclusions,
};
use crate::tracker::{ConnectionGuard, ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

pub fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_pipeline_test_{tag}_{}_{nanos}",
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
        Box::pin(async move { Err(anyhow!("测试解析失败：{domain}")) })
    }
}

pub struct MockProcessBackend {
    pub responses: HashMap<SocketQuery, ProcessIdentity>,
}

impl ProcessLookupBackend for MockProcessBackend {
    fn lookup_batch(&self, queries: &[SocketQuery]) -> io::Result<Vec<Option<ProcessIdentity>>> {
        Ok(queries
            .iter()
            .map(|query| self.responses.get(query).cloned())
            .collect())
    }
}

pub fn build_test_pipeline(
    dir: &Path,
    domain_resolver: Arc<dyn DomainResolver>,
    coordinator: ProcessLookupCoordinator,
) -> (CorePipeline, Arc<ConnectionTracker>) {
    let paths = RoutingPaths::from_data_dir(dir);
    let active_routes = ActiveRouteTable::new();
    let fake_ips = Arc::new(FakeIpManager::default());
    let dns = Arc::new(DnsResolver::with_active_routes(
        Arc::clone(&fake_ips),
        active_routes.clone(),
    ));
    let routing = RoutingEngine::new(
        paths,
        RoutingMode::Rule,
        TunExclusions::default(),
        Some(Arc::clone(&domain_resolver)),
    );
    let tracker = Arc::new(ConnectionTracker::new());
    let pipeline = CorePipeline::with_components(
        routing,
        active_routes,
        fake_ips,
        dns,
        domain_resolver,
        coordinator,
        Arc::clone(&tracker),
    );
    (pipeline, tracker)
}

pub fn sample_probe_tcp_inputs(addr: SocketAddr) -> (ConnectionMeta, RouteDecision) {
    let meta = ConnectionMeta {
        inbound_type: InboundType::Tun,
        network: NetworkType::Tcp,
        host: "fail.example".to_owned(),
        destination_ip: Some(addr.ip()),
        destination_port: addr.port(),
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 40001,
        process_name: None,
        process_path: None,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
    };
    let decision = RouteDecision {
        action: RouteAction::Direct,
        source: MatchSource::Rule,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: vec![addr.ip()],
        track_policy: TrackPolicy::Tracked,
    };
    (meta, decision)
}

pub fn register_tracked_conn(
    tracker: &ConnectionTracker,
    host: &str,
    dst_ip: Option<IpAddr>,
    outbound: &str,
) -> ConnectionGuard {
    tracker.register(
        ConnectionMeta {
            inbound_type: InboundType::Tun,
            network: NetworkType::Tcp,
            host: host.to_owned(),
            destination_ip: dst_ip,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            source_port: 50000,
            process_name: None,
            process_path: None,
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: outbound.to_owned(),
        },
        None,
    )
}

pub async fn spawn_mock_ss_server(
    group: &str,
    user_psk: &str,
    server_psk: &str,
    expected_domain: &'static str,
    expected_port: u16,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_cfg = ServerConfig::new(
        endpoint,
        server_psk.to_owned(),
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
    )
    .unwrap();
    let user = ServerUser::with_encoded_key(group, user_psk).unwrap();
    let expected_key = user.key().to_vec();
    let mut user_manager = ServerUserManager::new();
    user_manager.add_user(user);
    let user_manager = Arc::new(user_manager);
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = ProxyServerStream::from_stream_with_user_manager(
            SsContext::new_shared(ServerType::Server),
            tcp,
            server_cfg.method(),
            server_cfg.key(),
            Some(user_manager),
        );
        let target = stream.handshake().await.unwrap();
        assert_eq!(
            target,
            Address::DomainNameAddress(expected_domain.to_owned(), expected_port)
        );
        assert_eq!(stream.user_key(), Some(expected_key.as_slice()));
        let mut buf = [0_u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
        let mut tail = [0_u8; 8];
        let _ = stream.read(&mut tail).await;
    });
    (endpoint, handle)
}
