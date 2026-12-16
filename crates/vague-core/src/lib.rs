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

/// 代理入口监听参数，由运行方映射并注入。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyListenerConfig {
    pub allow_lan: bool,
    pub bind_address: String,
    pub port: u16,
}

impl ProxyListenerConfig {
    pub fn new(allow_lan: bool, bind_address: impl Into<String>, port: u16) -> Self {
        Self {
            allow_lan,
            bind_address: bind_address.into(),
            port,
        }
    }
}

impl Default for ProxyListenerConfig {
    fn default() -> Self {
        Self::new(false, "127.0.0.1", 7890)
    }
}

/// TUN 流量配置和会话生命周期边界。
pub mod tun_flow {
    use std::collections::BTreeMap;
    use std::fmt;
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

    /// 标识单个 TUN 会话，不代表核心进程代次或进程标识。
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct TunSessionId(pub(crate) u64);

    impl TunSessionId {
        /// 创建一个新的进程内唯一 TUN 流标识。
        pub fn new() -> Self {
            Self(crate::flow_log::next_flow_id())
        }
        pub const fn get(self) -> u64 {
            self.0
        }
    }

    impl Default for TunSessionId {
        fn default() -> Self {
            Self::new()
        }
    }
    impl fmt::Display for TunSessionId {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(formatter)
        }
    }

    /// TUN 会话停止信号由会话所有者创建并控制。
    #[derive(Clone)]
    pub struct TunSessionContext {
        id: TunSessionId,
        stop: watch::Receiver<bool>,
    }

    impl TunSessionContext {
        pub fn new(id: TunSessionId, stop: watch::Receiver<bool>) -> Self {
            Self { id, stop }
        }
        /// 为一条 TUN 流生成独立标识，同时共享外层服务的停止信号。
        pub fn new_flow(&self) -> Self {
            Self {
                id: TunSessionId::new(),
                stop: self.stop.clone(),
            }
        }
        pub const fn id(&self) -> TunSessionId {
            self.id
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
pub use tun_flow::{SsProxyConfig, TunSessionContext, TunSessionId};

#[cfg(test)]
#[path = "lib_test.rs"]
mod tests;
