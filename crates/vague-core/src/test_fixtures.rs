use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use dnsbox::{Class as WireClass, Flags, MessageBuilder, NameBuf, Rtype};

use crate::dns::{DnsResolver, FakeIpManager};
use crate::pipeline::CorePipeline;
use crate::routing::process_lookup::ProcessLookupCoordinator;
use crate::routing::{
    ActiveRouteTable, DomainResolver, IpFamily, ResolveFuture, RoutingEngine, RoutingMode,
    RoutingPaths, TunExclusions,
};
use crate::tracker::ConnectionTracker;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn temp_data_dir(prefix: &str, tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "{prefix}_{tag}_{}_{nanos}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::create_dir_all(dir.join("geodata")).unwrap();
    dir
}

pub(crate) struct StubDomainResolver(pub(crate) IpAddr);

impl DomainResolver for StubDomainResolver {
    fn resolve(&self, _domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let ip = self.0;
        Box::pin(async move { Ok(vec![ip]) })
    }
}

pub(crate) struct FailingDomainResolver;

impl DomainResolver for FailingDomainResolver {
    fn resolve(&self, domain: &str, _family_hint: Option<IpFamily>) -> ResolveFuture {
        let domain = domain.to_owned();
        Box::pin(async move { Err(anyhow!("测试解析失败：{domain}")) })
    }
}

pub(crate) fn build_pipeline_with_components(
    dir: &Path,
    mode: RoutingMode,
    domain_resolver: Arc<dyn DomainResolver>,
    process_lookup: ProcessLookupCoordinator,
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
        mode,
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
        process_lookup,
        Arc::clone(&tracker),
    );
    (pipeline, tracker)
}

pub(crate) fn sample_quic_v1_initial(payload_len: usize) -> Vec<u8> {
    let mut packet = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08];
    packet.extend_from_slice(&[0x11; 8]);
    packet.push(0x04);
    packet.extend_from_slice(&[0x22; 4]);
    packet.push(0x00);
    packet.push(payload_len as u8);
    packet.extend(std::iter::repeat_n(0xaa, payload_len));
    packet
}

pub(crate) fn sample_dns_query(id: u16, domain: &str) -> Vec<u8> {
    let name = NameBuf::from_str(domain).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_id(id);
    builder.set_flags(Flags::default().with_rd(true));
    builder.push_question(&name, Rtype::A, WireClass::IN).unwrap();
    builder.finish()
}
