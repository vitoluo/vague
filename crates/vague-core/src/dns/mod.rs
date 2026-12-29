pub mod cache;
pub mod fake_ip;
pub mod leak_filter;
pub mod query;
mod query_log;
pub mod response;
#[doc(hidden)]
pub mod split;
pub mod system_takeover;
#[cfg(target_os = "macos")]
mod system_takeover_macos;
pub mod traffic;
pub(crate) mod upstream;

pub use fake_ip::{FakeIpManager, RecordType};
pub use query::{DnsResolver, DnsResponse};
pub use traffic::{DnsTcpSession, TcpDnsClassifier, TcpDnsProbe, is_dns_datagram};
