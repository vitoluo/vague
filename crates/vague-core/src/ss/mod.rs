mod identity;
mod replay;
pub mod tcp;
pub mod udp;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::{Context as ShadowsocksContext, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::Address;
use tokio::sync::watch;

use crate::SsProxyConfig;

use self::identity::{ClientIdAllocator, ClientIdError};

pub(super) type StopFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

pub(super) trait ManagedSession: Send + Sync {
    fn stop(&self);
}

struct ScopeState {
    stopped: bool,
    sessions: Vec<Weak<dyn ManagedSession>>,
}

pub(super) struct Scope {
    state: Mutex<ScopeState>,
    stopped: watch::Sender<bool>,
}

impl Scope {
    fn new() -> Arc<Self> {
        let (stopped, _) = watch::channel(false);
        Arc::new(Self {
            state: Mutex::new(ScopeState {
                stopped: false,
                sessions: Vec::new(),
            }),
            stopped,
        })
    }

    fn register(&self, session: &Arc<dyn ManagedSession>) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| scope_error())?;
        if state.stopped {
            return Err(scope_error());
        }
        state.sessions.retain(|session| session.strong_count() != 0);
        state.sessions.push(Arc::downgrade(session));
        Ok(())
    }

    fn stop(&self) {
        let sessions = if let Ok(mut state) = self.state.lock() {
            if state.stopped {
                Vec::new()
            } else {
                state.stopped = true;
                state
                    .sessions
                    .iter()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>()
            }
        } else {
            Vec::new()
        };
        self.stopped.send_replace(true);
        for session in sessions {
            session.stop();
        }
    }

    fn is_stopped(&self) -> bool {
        match self.state.lock() {
            Ok(state) => state.stopped,
            Err(_) => true,
        }
    }
}

/// 进程内 TCP/UDP 共用同一个 ShadowsocksContext。
pub(super) fn client_context() -> SharedContext {
    static CONTEXT: OnceLock<SharedContext> = OnceLock::new();
    CONTEXT
        .get_or_init(|| ShadowsocksContext::new_shared(ServerType::Local))
        .clone()
}

/// 只保存同一客户端共享的SS身份分配器与懒解析服务端配置。
struct ClientResources {
    client_ids: ClientIdAllocator,
    server_config: OnceLock<ServerConfig>,
    user_server_configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl ClientResources {
    fn new() -> Result<Self, ClientIdError> {
        Ok(Self {
            client_ids: ClientIdAllocator::new()?,
            server_config: OnceLock::new(),
            user_server_configs: Mutex::new(HashMap::new()),
        })
    }

    fn allocate_client_id(&self) -> Result<u64, ClientIdError> {
        self.client_ids.allocate()
    }
}

/// 仅含通用SS端点及密码的转发客户端。
#[derive(Clone)]
pub struct SsProxyClient {
    config: SsProxyConfig,
    resources: Arc<ClientResources>,
    scope: Arc<Scope>,
}

impl SsProxyClient {
    pub fn new(config: SsProxyConfig) -> io::Result<Self> {
        let resources = Arc::new(ClientResources::new().map_err(client_id_error)?);
        Ok(Self {
            config,
            resources,
            scope: Scope::new(),
        })
    }

    pub fn config(&self) -> &SsProxyConfig {
        &self.config
    }

    pub fn shares_lifecycle_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope)
    }

    pub async fn connect_tcp(&self, target: Target) -> io::Result<tcp::TcpConnection> {
        tcp::connect_tcp(self, target).await
    }

    pub async fn connect_tcp_with_deadline_and_cancel(
        &self,
        target: Target,
        deadline: tokio::time::Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> io::Result<tcp::TcpConnection> {
        tcp::connect_tcp_with_deadline_and_cancel(self, target, deadline, cancel).await
    }

    pub async fn open_udp(&self) -> io::Result<udp::UdpAssociation> {
        udp::open_udp(self).await
    }

    pub fn stop(&self) {
        self.scope.stop();
    }

    pub(super) fn register_session(&self, session: &Arc<dyn ManagedSession>) -> io::Result<()> {
        self.scope.register(session)
    }

    pub fn is_stopped(&self) -> bool {
        self.scope.is_stopped()
    }

    pub fn stopped(&self) -> watch::Receiver<bool> {
        self.scope.stopped.subscribe()
    }

    pub(crate) fn allocate_client_id(&self) -> io::Result<u64> {
        self.resources.allocate_client_id().map_err(client_id_error)
    }

    pub(crate) fn server_config(&self) -> io::Result<&ServerConfig> {
        if let Some(config) = self.resources.server_config.get() {
            return Ok(config);
        }
        let parsed = ServerConfig::new(
            self.config.endpoint(),
            self.config.password().to_owned(),
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "SS代理配置无效"))?;
        Ok(self.resources.server_config.get_or_init(|| parsed))
    }

    /// 按路由目标名称构造并缓存 SS2022 多用户 ServerConfig；未知目标返回 None。
    pub(crate) fn server_config_for_target(
        &self,
        target_name: &str,
    ) -> io::Result<Option<Arc<ServerConfig>>> {
        let Some(user_psk) = self.config.user_psk(target_name) else {
            return Ok(None);
        };
        {
            let cache = self
                .resources
                .user_server_configs
                .lock()
                .map_err(|_| io::Error::other("SS多用户配置缓存锁不可用"))?;
            if let Some(config) = cache.get(target_name) {
                return Ok(Some(Arc::clone(config)));
            }
        }

        let combined_psk = format!("{}:{user_psk}", self.config.password());
        let parsed = Arc::new(
            ServerConfig::new(
                self.config.endpoint(),
                combined_psk,
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "SS多用户代理配置无效"))?,
        );

        let mut cache = self
            .resources
            .user_server_configs
            .lock()
            .map_err(|_| io::Error::other("SS多用户配置缓存锁不可用"))?;
        let entry = cache
            .entry(target_name.to_owned())
            .or_insert_with(|| Arc::clone(&parsed));
        Ok(Some(Arc::clone(entry)))
    }
}

fn client_id_error(error: ClientIdError) -> io::Error {
    io::Error::other(match error {
        ClientIdError::Exhausted => "SS客户端身份空间已耗尽",
        ClientIdError::StateLock => "SS客户端身份状态不可用",
        ClientIdError::Cipher => "SS客户端身份加密器不可用",
        ClientIdError::Encoding => "SS客户端身份编码无效",
    })
}

fn scope_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "SS转发会话已停止")
}

fn cancellation_future<T>(
    mut client: watch::Receiver<bool>,
    mut session: watch::Receiver<T>,
    active_session: T,
) -> StopFuture
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    Box::pin(async move {
        if !*client.borrow() && *session.borrow() == active_session {
            tokio::select! {
                _ = client.changed() => {}
                _ = session.changed() => {}
            }
        }
    })
}

#[derive(Clone, PartialEq, Eq)]
pub enum Target {
    Domain { host: String, port: u16 },
    Ip(SocketAddr),
}

impl Target {
    pub fn domain(host: impl Into<String>, port: u16) -> io::Result<Self> {
        let host = host.into();
        if host.is_empty() || host.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "域名目标长度无效",
            ));
        }
        Ok(Self::Domain { host, port })
    }

    pub fn ip(address: SocketAddr) -> Self {
        Self::Ip(address)
    }

    pub(crate) fn shadowsocks_address(&self) -> io::Result<Address> {
        match self {
            Self::Domain { host, port } if !host.is_empty() && host.len() <= 255 => {
                Ok(Address::DomainNameAddress(host.clone(), *port))
            }
            Self::Domain { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "域名目标长度无效",
            )),
            Self::Ip(address) => Ok(Address::SocketAddress(*address)),
        }
    }
}

impl From<SocketAddr> for Target {
    fn from(address: SocketAddr) -> Self {
        Self::Ip(address)
    }
}
