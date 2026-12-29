use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
use crate::routing::process_lookup::{ProcessLookupBackend, ProcessLookupCoordinator};
use crate::routing::{DomainResolver, MatchSource, RouteAction, RouteDecision, RoutingMode, TrackPolicy};
pub(crate) use crate::test_fixtures::{FailingDomainResolver, StubDomainResolver};
use crate::tracker::{ConnectionGuard, ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

pub fn temp_data_dir(tag: &str) -> PathBuf {
    crate::test_fixtures::temp_data_dir("vague_pipeline_test", tag)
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
    crate::test_fixtures::build_pipeline_with_components(
        dir,
        RoutingMode::Rule,
        domain_resolver,
        coordinator,
    )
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
