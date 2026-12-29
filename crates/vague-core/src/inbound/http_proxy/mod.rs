use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::{
    net::TcpListener,
    sync::watch,
    task::{AbortHandle, Id, JoinHandle, JoinSet},
};

use crate::ProxyListenerConfig;
use crate::pipeline::CorePipeline;

mod body;
mod origin;
mod parse;
mod session;
mod tunnel;

pub use body::SessionBody;
#[cfg(test)]
pub(crate) use session::serve_io_with_options;
pub use session::{serve, serve_with_tls_config};

static NEXT_CLIENT_CONN_ID: AtomicU64 = AtomicU64::new(1);

fn next_client_conn_id() -> u64 {
    NEXT_CLIENT_CONN_ID.fetch_add(1, Ordering::Relaxed).max(1)
}

pub use vague_rule::proxy_config::system_proxy_host;

fn is_ipv6_unavailable(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(
                libc::EAFNOSUPPORT
                    | libc::EPROTONOSUPPORT
                    | libc::EADDRNOTAVAIL
                    | libc::ENOPROTOOPT
            )
        )
    }
    #[cfg(windows)]
    {
        // WSAEAFNOSUPPORT / WSAEPROTONOSUPPORT / WSAEADDRNOTAVAIL / WSAENOPROTOOPT
        matches!(error.raw_os_error(), Some(10047 | 10043 | 10049 | 10042))
    }
}

async fn bind_tcp(address: IpAddr, port: u16) -> io::Result<Vec<TcpListener>> {
    if !address.is_unspecified() {
        return TcpListener::bind(SocketAddr::new(address, port))
            .await
            .map(|listener| vec![listener]);
    }
    let mut listeners = Vec::with_capacity(2);
    match TcpListener::bind(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::UNSPECIFIED,
        port,
        0,
        0,
    )))
    .await
    {
        Ok(v6) => listeners.push(v6),
        Err(error) if !address.is_ipv6() && is_ipv6_unavailable(&error) => {
            crate::log::warning(format_args!(
                "HTTP 代理 IPv6 监听不可用，回退纯 IPv4：{error}"
            ));
        }
        Err(error) => return Err(error),
    }
    match TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        port,
    )))
    .await
    {
        Ok(v4) => listeners.push(v4),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse && !listeners.is_empty() => {}
        Err(error) => return Err(error),
    }
    Ok(listeners)
}

/// 可跨线程同步触发 HTTP 代理监听停止的控制句柄。
#[derive(Clone)]
pub struct HttpProxyStopHandle {
    shutdown: watch::Sender<bool>,
    abort_handles: Arc<Mutex<Vec<AbortHandle>>>,
}

impl HttpProxyStopHandle {
    /// 立即停止监听并强制中止当前活跃客户端连接任务，不触碰共享核心生命周期。
    pub fn stop(&self) {
        self.shutdown.send_replace(true);
        let handles = self
            .abort_handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in handles.iter() {
            handle.abort();
        }
    }

    pub fn is_stopped(&self) -> bool {
        *self.shutdown.borrow()
    }
}

/// 实例化 HTTP 系统代理服务器，绑定共享 `CorePipeline`。
pub struct HttpProxyServer {
    settings: ProxyListenerConfig,
    local_addrs: Vec<SocketAddr>,
    stop_handle: HttpProxyStopHandle,
    tasks: Vec<JoinHandle<Result<(), String>>>,
}

impl HttpProxyServer {
    /// 启动 HTTP/HTTPS CONNECT 代理监听服务器（端口与绑定地址由 `validate_proxy_config` 统一校验）。
    pub async fn start(settings: ProxyListenerConfig, pipeline: CorePipeline) -> io::Result<Self> {
        let address =
            vague_rule::proxy_config::parse_bind_address(settings.allow_lan, &settings.bind_address)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let tcp_listeners = bind_tcp(address, settings.port).await?;
        let local_addrs = collect_local_addrs(&tcp_listeners)?;
        let (shutdown, _) = watch::channel(false);
        let tasks = tcp_listeners
            .into_iter()
            .map(|listener| spawn_listener_task(listener, shutdown.subscribe(), pipeline.clone()))
            .collect::<Vec<_>>();
        let abort_handles = tasks.iter().map(JoinHandle::abort_handle).collect();
        let stop_handle = HttpProxyStopHandle {
            shutdown,
            abort_handles: Arc::new(Mutex::new(abort_handles)),
        };
        Ok(Self {
            settings,
            local_addrs,
            stop_handle,
            tasks,
        })
    }

    pub fn settings(&self) -> &ProxyListenerConfig {
        &self.settings
    }

    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    pub fn stop_handle(&self) -> HttpProxyStopHandle {
        self.stop_handle.clone()
    }

    pub fn is_stopped(&self) -> bool {
        self.stop_handle.is_stopped()
    }

    /// 立即停止监听并强制中止活跃会话任务。
    pub fn stop(&mut self) {
        self.stop_handle.stop();
        self.tasks.clear();
    }

    /// 停止监听、强制中止会话任务并等待监听套接字完全释放。
    pub async fn stop_and_wait(&mut self) {
        self.stop_handle.stop();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for HttpProxyServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn collect_local_addrs(listeners: &[TcpListener]) -> io::Result<Vec<SocketAddr>> {
    let mut local_addrs = Vec::with_capacity(listeners.len());
    for listener in listeners {
        local_addrs.push(listener.local_addr()?);
    }
    Ok(local_addrs)
}

fn spawn_listener_task(
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
    pipeline: CorePipeline,
) -> JoinHandle<Result<(), String>> {
    tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        let mut session_ids = HashMap::<Id, u64>::new();
        let mut shutdown_error = None;
        while accept_next_or_reap(
            &listener,
            &mut stop,
            &pipeline,
            &mut sessions,
            &mut session_ids,
            &mut shutdown_error,
        )
        .await
        {}
        while let Some(joined) = sessions.join_next_with_id().await {
            collect_session_result(joined, true, &mut shutdown_error, &mut session_ids);
        }
        shutdown_error.map_or(Ok(()), Err)
    })
}

async fn accept_next_or_reap(
    listener: &TcpListener,
    stop: &mut watch::Receiver<bool>,
    pipeline: &CorePipeline,
    sessions: &mut JoinSet<(u64, Result<(), String>)>,
    session_ids: &mut HashMap<Id, u64>,
    shutdown_error: &mut Option<String>,
) -> bool {
    tokio::select! {
        changed = stop.changed() => !(changed.is_err() || *stop.borrow()),
        joined = sessions.join_next_with_id(), if !sessions.is_empty() => {
            if let Some(joined) = joined {
                collect_session_result(joined, *stop.borrow(), shutdown_error, session_ids);
            }
            true
        }
        accepted = listener.accept() => {
            if let Ok((stream, _peer)) = accepted {
                spawn_client_session(stream, stop.clone(), pipeline.clone(), sessions, session_ids);
            } else if let Err(error) = accepted {
                crate::log::error(format_args!("接受代理 TCP 连接失败：{error}"));
            }
            true
        }
    }
}

fn spawn_client_session(
    stream: tokio::net::TcpStream,
    stop: watch::Receiver<bool>,
    pipeline: CorePipeline,
    sessions: &mut JoinSet<(u64, Result<(), String>)>,
    session_ids: &mut HashMap<Id, u64>,
) {
    let client_conn_id = next_client_conn_id();
    let task_id = sessions.spawn(async move {
        if *stop.borrow() {
            return (client_conn_id, Ok(()));
        }
        let result = serve(stream, stop, pipeline)
            .await
            .map_err(|error| error.to_string());
        (client_conn_id, result)
    });
    session_ids.insert(task_id.id(), client_conn_id);
}

type ListenerSessionResult = Result<(Id, (u64, Result<(), String>)), tokio::task::JoinError>;

fn collect_session_result(
    result: ListenerSessionResult,
    stopping: bool,
    first_error: &mut Option<String>,
    session_ids: &mut HashMap<Id, u64>,
) {
    let (client_conn_id, error) = match result {
        Ok((task_id, (client_conn_id, result))) => {
            session_ids.remove(&task_id);
            let Err(error) = result else {
                return;
            };
            (client_conn_id, error)
        }
        Err(error) => {
            let client_conn_id = session_ids.remove(&error.id()).unwrap_or_default();
            (client_conn_id, format!("代理客户端会话任务异常结束：{error}"))
        }
    };
    if stopping {
        first_error.get_or_insert(error.clone());
    }
    crate::log::error(format_args!(
        "代理客户端会话收束 client_conn={client_conn_id}：{error}"
    ));
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
