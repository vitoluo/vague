#![forbid(unsafe_code)]

pub(crate) use vague_common::log;
pub(crate) use vague_platform as platform;

pub mod dns;
pub(crate) mod flow_log;
pub mod inbound;
pub mod outbound;
pub mod pipeline;
pub mod probe;
pub(crate) mod relay;
pub mod routing;
pub mod ss;
pub mod tracker;
pub mod tun;

pub use vague_rule::proxy_config::ProxyListenerConfig;

/// TUN 流量配置和会话生命周期边界。
pub mod tun_flow {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::sync::watch;

    /// 由调用方提供的 Shadowsocks 代理连接信息。
    #[derive(Clone, Eq, PartialEq)]
    pub struct SsProxyConfig {
        endpoint: SocketAddr,
        password: Arc<str>,
        user_psks: Arc<BTreeMap<String, Arc<str>>>,
    }

    impl SsProxyConfig {
        pub fn new(endpoint: SocketAddr, password: impl Into<Arc<str>>) -> Self {
            Self {
                endpoint,
                password: password.into(),
                user_psks: Arc::new(BTreeMap::new()),
            }
        }

        pub fn with_user_psks(
            endpoint: SocketAddr,
            password: impl Into<Arc<str>>,
            user_psks: impl IntoIterator<Item = (String, String)>,
        ) -> Self {
            let map = user_psks
                .into_iter()
                .map(|(target, psk)| (target, Arc::<str>::from(psk)))
                .collect();
            Self {
                endpoint,
                password: password.into(),
                user_psks: Arc::new(map),
            }
        }

        pub fn endpoint(&self) -> SocketAddr {
            self.endpoint
        }

        pub fn password(&self) -> &str {
            &self.password
        }

        pub fn user_psks(&self) -> &BTreeMap<String, Arc<str>> {
            &self.user_psks
        }

        pub fn user_psk(&self, target: &str) -> Option<&str> {
            self.user_psks.get(target).map(AsRef::as_ref)
        }
    }

    /// TUN 停止信号由所有者创建并控制。
    #[derive(Clone)]
    pub struct TunSessionContext {
        stop: watch::Receiver<bool>,
    }

    impl TunSessionContext {
        pub fn new(stop: watch::Receiver<bool>) -> Self {
            Self { stop }
        }
        pub fn stop_signal(&self) -> watch::Receiver<bool> {
            self.stop.clone()
        }
        pub fn is_stopping(&self) -> bool {
            *self.stop.borrow()
        }
        pub async fn stopped(&mut self) {
            while !self.is_stopping() {
                if self.stop.changed().await.is_err() {
                    break;
                }
            }
        }
    }
}

pub use ss::SsProxyClient;
pub use tun_flow::{SsProxyConfig, TunSessionContext};

#[cfg(test)]
pub(crate) mod test_fixtures;

#[cfg(test)]
#[path = "lib_test.rs"]
mod tests;
