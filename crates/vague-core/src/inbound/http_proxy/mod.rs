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
mod parse;
mod pool;
mod session;
mod tunnel;

pub use body::SessionBody;
#[cfg(test)]
pub(crate) use session::serve_io_with_options;
pub use session::{serve, serve_with_tls_config};

static NEXT_PROXY_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_proxy_session_id() -> u64 {
    NEXT_PROXY_SESSION_ID.fetch_add(1, Ordering::Relaxed).max(1)
}

fn bind_address(settings: &ProxyListenerConfig) -> Result<IpAddr, String> {
    if !settings.allow_lan {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let address = settings.bind_address.trim();
    if address == "*" {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    address
        .parse::<IpAddr>()
        .map_err(|error| format!("监听地址无效：{error}"))
}

/// 返回代理监听地址对应的系统代理主机。
pub fn system_proxy_host(settings: &ProxyListenerConfig) -> Result<String, String> {
    let address = bind_address(settings)?;
    if address.is_unspecified() {
        Ok(Ipv4Addr::LOCALHOST.to_string())
    } else {
        Ok(address.to_string())
    }
}

async fn bind_tcp(address: IpAddr, port: u16) -> io::Result<Vec<TcpListener>> {
    if !address.is_unspecified() {
        return TcpListener::bind(SocketAddr::new(address, port))
            .await
            .map(|listener| vec![listener]);
    }
    let v6 = TcpListener::bind(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::UNSPECIFIED,
        port,
        0,
        0,
    )))
    .await?;
    let mut listeners = vec![v6];
    match TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        port,
    )))
    .await
    {
        Ok(v4) => listeners.push(v4),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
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
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
    /// 启动 HTTP/HTTPS CONNECT 代理监听服务器。
    pub async fn start(settings: ProxyListenerConfig, pipeline: CorePipeline) -> io::Result<Self> {
        if settings.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "代理监听端口必须在 1 到 65535 之间",
            ));
        }
        let address = bind_address(&settings)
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
    let session_id = next_proxy_session_id();
    let task_id = sessions.spawn(async move {
        if *stop.borrow() {
            return (session_id, Ok(()));
        }
        let result = serve(stream, stop, pipeline)
            .await
            .map_err(|error| error.to_string());
        (session_id, result)
    });
    session_ids.insert(task_id.id(), session_id);
}

type ListenerSessionResult = Result<(Id, (u64, Result<(), String>)), tokio::task::JoinError>;

fn collect_session_result(
    result: ListenerSessionResult,
    stopping: bool,
    first_error: &mut Option<String>,
    session_ids: &mut HashMap<Id, u64>,
) {
    let (session_id, error) = match result {
        Ok((task_id, (session_id, result))) => {
            session_ids.remove(&task_id);
            let Err(error) = result else {
                return;
            };
            (session_id, error)
        }
        Err(error) => {
            let session_id = session_ids.remove(&error.id()).unwrap_or_default();
            (session_id, format!("代理客户端会话任务异常结束：{error}"))
        }
    };
    if stopping {
        first_error.get_or_insert(error.clone());
    }
    crate::log::error(format_args!(
        "代理客户端会话收束 session=proxy-{session_id}：{error}"
    ));
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
