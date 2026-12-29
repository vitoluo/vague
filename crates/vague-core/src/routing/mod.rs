use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};

use arc_swap::ArcSwapOption;

use route_manager::{Route, RouteListener, RouteListenerShutdown, RouteManager};
use tokio::sync::watch;
use vague_rule::{FakeIpPools, OutboundPriority};

use crate::platform;
use crate::tun::TunDevice;

pub mod engine;
pub mod geodata;
pub mod matcher;
pub mod parser;
pub mod process_exclusion;
pub mod process_lookup;
pub mod protocol;
pub mod resolver;
pub mod ruleset;
pub mod takeover;

pub use engine::{
    InboundKind, MatchSource, ReloadTarget, RouteAction, RouteDecision, RouteRequest,
    RoutingEngine, RoutingMode, RoutingPaths, RuleSnapshotEntry, TrackPolicy, TunExclusions,
};
pub use matcher::EvalOutcome;
pub use process_exclusion::FlowProtocol;
pub use resolver::{CoreDnsDomainResolver, DomainResolver, IpFamily, ResolveFuture};

/// 无锁 IPv6 运行能力与出站优先级状态（全原子字段）。
pub struct IpRuntimeState {
    ipv6_stack_available: bool,
    ipv6_outbound_available: AtomicBool,
    outbound_priority: AtomicU8,
}

impl Default for IpRuntimeState {
    fn default() -> Self {
        Self::with_initial(false, false, OutboundPriority::PreferIpv4)
    }
}

impl IpRuntimeState {
    pub fn new(ipv6_stack_available: bool) -> Self {
        Self::with_initial(ipv6_stack_available, false, OutboundPriority::PreferIpv4)
    }

    pub fn with_initial(
        ipv6_stack_available: bool,
        ipv6_outbound_available: bool,
        priority: OutboundPriority,
    ) -> Self {
        Self {
            ipv6_stack_available,
            ipv6_outbound_available: AtomicBool::new(ipv6_outbound_available),
            outbound_priority: AtomicU8::new(encode_outbound_priority(priority)),
        }
    }

    pub fn ipv6_stack_available(&self) -> bool {
        self.ipv6_stack_available
    }

    pub fn ipv6_outbound_available(&self) -> bool {
        self.ipv6_stack_available && self.ipv6_outbound_available.load(Ordering::Acquire)
    }

    pub fn set_ipv6_outbound_available(&self, available: bool) {
        self.ipv6_outbound_available
            .store(self.ipv6_stack_available && available, Ordering::Release);
    }

    pub fn outbound_priority(&self) -> OutboundPriority {
        decode_outbound_priority(self.outbound_priority.load(Ordering::Acquire))
    }

    pub fn set_outbound_priority(&self, priority: OutboundPriority) {
        self.outbound_priority
            .store(encode_outbound_priority(priority), Ordering::Release);
    }
}

fn encode_outbound_priority(priority: OutboundPriority) -> u8 {
    match priority {
        OutboundPriority::PreferIpv4 => 0,
        OutboundPriority::PreferIpv6 => 1,
    }
}

fn decode_outbound_priority(raw: u8) -> OutboundPriority {
    if raw == 1 {
        OutboundPriority::PreferIpv6
    } else {
        OutboundPriority::PreferIpv4
    }
}

/// 基于协议栈可用性、默认 IPv6 路由与本机单播地址判定是否存在可用 IPv6 出站（零发包）。
pub fn has_usable_ipv6_outbound(
    stack_ok: bool,
    ipv6_routes: &[Route],
    addrs: &[(IpAddr, u8)],
    pools: &FakeIpPools,
) -> bool {
    if !stack_ok {
        return false;
    }
    let has_default_route = ipv6_routes.iter().any(|route| {
        route.destination().is_ipv6()
            && route.prefix() == 0
            && route.destination().is_unspecified()
            && route_is_forwarding_candidate(route)
    });
    if !has_default_route {
        return false;
    }
    addrs.iter().any(|(addr, _)| {
        let IpAddr::V6(v6) = *addr else {
            return false;
        };
        !v6.is_loopback()
            && !v6.is_unspecified()
            && !v6.is_multicast()
            && !v6.is_unicast_link_local()
            && v6.to_ipv4_mapped().is_none()
            && !pools.contains(IpAddr::V6(v6))
    })
}

/// 只读双栈原始路由快照。
#[derive(Debug)]
pub struct RouteSnapshot {
    ipv4: Arc<[Route]>,
    ipv6: Arc<[Route]>,
}

impl RouteSnapshot {
    fn from_routes(routes: Vec<Route>) -> Self {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for route in routes {
            match route.destination() {
                IpAddr::V4(_) => ipv4.push(route),
                IpAddr::V6(_) => ipv6.push(route),
            }
        }
        Self {
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        }
    }

    /// 在创建 TUN 设备前读取系统路由，作为 Fake-IP 冲突检查基线。
    pub fn capture_system() -> io::Result<Self> {
        Ok(Self::from_routes(read_routes()?))
    }

    pub fn ipv4(&self) -> &[Route] {
        &self.ipv4
    }

    pub fn ipv6(&self) -> &[Route] {
        &self.ipv6
    }
}

/// 使用当前会话实际 TUN 身份维护原始路由快照。
pub struct RouteTable {
    identity: platform::tun::Identity,
    snapshot: Arc<RwLock<Arc<RouteSnapshot>>>,
    version: Arc<watch::Sender<u64>>,
    signal: Arc<ListenerSignal>,
    device_shutdown: watch::Receiver<bool>,
    listener_shutdown: RouteListenerShutdown,
    shutdown_notified: Arc<AtomicBool>,
    runtime: Mutex<Option<RouteListenerRuntime>>,
}

impl RouteTable {
    /// 先订阅路由变化，再读取并发布初始快照。
    pub fn new(device: &TunDevice) -> io::Result<Self> {
        let identity = device.routing_identity();
        let device_shutdown = device.routing_shutdown_receiver();
        let mut runtime = RouteListenerRuntime::start()?;
        let snapshot = Arc::new(RwLock::new(Arc::new(
            RouteSnapshot::from_routes(Vec::new()),
        )));
        let (version_tx, _) = watch::channel(0);
        let version = Arc::new(version_tx);
        let signal = Arc::clone(&runtime.signal);
        let listener_shutdown = runtime.shutdown.clone();
        let shutdown_notified = Arc::clone(&runtime.shutdown_notified);
        let initial_generation = match initialize_snapshot(
            &identity,
            &signal,
            &device_shutdown,
            &snapshot,
            Some(&version),
        ) {
            Ok(generation) => generation,
            Err(error) => {
                if let Err(cleanup_error) = runtime.shutdown() {
                    crate::log::error(format_args!(
                        "初始路由快照失败后关闭路由监听器失败：{cleanup_error}"
                    ));
                }
                return Err(error);
            }
        };
        if let Err(error) = runtime.start_refresh(
            identity.clone(),
            Arc::clone(&snapshot),
            Arc::clone(&version),
            initial_generation,
            device_shutdown.clone(),
        ) {
            if let Err(cleanup_error) = runtime.shutdown() {
                crate::log::error(format_args!(
                    "启动路由快照刷新任务失败后关闭监听器失败：{cleanup_error}"
                ));
            }
            return Err(error);
        }

        Ok(Self {
            identity,
            snapshot,
            version,
            signal,
            device_shutdown,
            listener_shutdown,
            shutdown_notified,
            runtime: Mutex::new(Some(runtime)),
        })
    }

    /// 返回当前路由快照版本号。
    pub fn version(&self) -> u64 {
        *self.version.borrow()
    }

    /// 订阅当前路由快照版本号变化通知。
    pub fn subscribe_version(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    pub fn snapshot(&self) -> io::Result<Arc<RouteSnapshot>> {
        let _state = lock_available_state(&self.signal, &self.device_shutdown)?;
        self.snapshot
            .read()
            .map(|snapshot| Arc::clone(&snapshot))
            .map_err(|_| io::Error::other("路由快照读取锁已中毒"))
    }

    pub fn identity(&self) -> &platform::tun::Identity {
        &self.identity
    }

    /// 按已过滤快照选择目标路由或同族默认出口，返回实际接口索引。
    pub fn select_interface(&self, destination: IpAddr) -> io::Result<u32> {
        let snapshot = self.snapshot()?;
        let routes = if destination.is_ipv4() {
            snapshot.ipv4()
        } else {
            snapshot.ipv6()
        };
        Self::select_interface_from_routes(
            routes,
            &destination,
            platform::tun::route_interface_index,
        )
    }

    pub fn select_interface_for_socket(&self, destination: SocketAddr) -> io::Result<u32> {
        let snapshot = self.snapshot()?;
        let routes = if destination.is_ipv4() {
            snapshot.ipv4()
        } else {
            snapshot.ipv6()
        };
        Self::select_interface_from_socket_routes(
            routes,
            destination,
            platform::tun::route_interface_index,
        )
    }

    fn select_interface_from_socket_routes<F>(
        routes: &[Route],
        destination: SocketAddr,
        resolve_interface: F,
    ) -> io::Result<u32>
    where
        F: FnMut(&Route) -> io::Result<u32>,
    {
        Self::select_interface_from_routes_with_scope(
            routes,
            &destination.ip(),
            socket_scope_interface(destination),
            resolve_interface,
        )
    }

    /// 按目标路由优先、同族默认路由后备的顺序选择出接口。
    fn select_interface_from_routes<F>(
        routes: &[Route],
        destination: &IpAddr,
        resolve_interface: F,
    ) -> io::Result<u32>
    where
        F: FnMut(&Route) -> io::Result<u32>,
    {
        Self::select_interface_from_routes_with_scope(routes, destination, None, resolve_interface)
    }

    fn select_interface_from_routes_with_scope<F>(
        routes: &[Route],
        destination: &IpAddr,
        required_interface: Option<u32>,
        mut resolve_interface: F,
    ) -> io::Result<u32>
    where
        F: FnMut(&Route) -> io::Result<u32>,
    {
        let (interface, target_error) = try_route_candidates_with_scope(
            routes,
            destination,
            false,
            required_interface,
            &mut resolve_interface,
        );
        if let Some(interface) = interface {
            return Ok(interface);
        }

        let (interface, default_error) = try_route_candidates_with_scope(
            routes,
            destination,
            true,
            required_interface,
            &mut resolve_interface,
        );
        if let Some(interface) = interface {
            return Ok(interface);
        }

        Err(default_error.or(target_error).unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("没有到达 {destination} 的可用同族路由或默认出口"),
            )
        }))
    }

    /// 在 TCP connect 或 UDP 首次使用前，按目标地址选择并绑定出接口。
    /// 按目标地址及其非零链路本地 scope 选路，不改动传入地址的 scope id。
    pub fn bind_socket(
        &self,
        socket: &socket2::Socket,
        destination: SocketAddr,
    ) -> io::Result<u32> {
        let interface_index = self.select_interface_for_socket(destination)?;
        platform::tun::bind_socket_to_interface(socket, interface_index, destination.is_ipv4())?;
        Ok(interface_index)
    }

    /// 创建并绑定按目标地址选定出接口的 TCP socket，调用方随后连接原目标地址。
    pub fn create_tcp_socket(&self, destination: SocketAddr) -> io::Result<socket2::Socket> {
        self.create_bound_socket(destination, socket2::Type::STREAM, socket2::Protocol::TCP)
    }

    /// 在调用方已选定的物理出接口上创建并绑定直连 TCP socket。
    pub fn create_tcp_socket_on(
        &self,
        destination: SocketAddr,
        interface_index: u32,
    ) -> io::Result<socket2::Socket> {
        self.create_bound_socket_on(
            destination,
            socket2::Type::STREAM,
            socket2::Protocol::TCP,
            interface_index,
        )
    }

    /// 创建并绑定按目标地址选定出接口的 UDP socket，调用方随后首次发送原目标地址。
    pub fn create_udp_socket(&self, destination: SocketAddr) -> io::Result<socket2::Socket> {
        self.create_bound_socket(destination, socket2::Type::DGRAM, socket2::Protocol::UDP)
    }

    /// 在调用方已选定的物理出接口上创建并绑定直连 UDP socket。
    pub fn create_udp_socket_on(
        &self,
        destination: SocketAddr,
        interface_index: u32,
    ) -> io::Result<socket2::Socket> {
        self.create_bound_socket_on(
            destination,
            socket2::Type::DGRAM,
            socket2::Protocol::UDP,
            interface_index,
        )
    }

    fn create_bound_socket(
        &self,
        destination: SocketAddr,
        socket_type: socket2::Type,
        protocol: socket2::Protocol,
    ) -> io::Result<socket2::Socket> {
        let interface_index = self.select_interface_for_socket(destination)?;
        self.create_bound_socket_on_unchecked(destination, socket_type, protocol, interface_index)
    }

    fn create_bound_socket_on(
        &self,
        destination: SocketAddr,
        socket_type: socket2::Type,
        protocol: socket2::Protocol,
        interface_index: u32,
    ) -> io::Result<socket2::Socket> {
        self.ensure_available()?;
        self.create_bound_socket_on_unchecked(destination, socket_type, protocol, interface_index)
    }

    fn create_bound_socket_on_unchecked(
        &self,
        destination: SocketAddr,
        socket_type: socket2::Type,
        protocol: socket2::Protocol,
        interface_index: u32,
    ) -> io::Result<socket2::Socket> {
        let domain = if destination.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = socket2::Socket::new(domain, socket_type, Some(protocol))?;
        platform::tun::bind_socket_to_interface(&socket, interface_index, destination.is_ipv4())?;
        Ok(socket)
    }

    /// 完整重读后一次替换快照，读取失败时保留当前快照。
    pub fn refresh(&self) -> io::Result<Arc<RouteSnapshot>> {
        self.ensure_available()?;
        if self
            .runtime
            .lock()
            .map_err(|_| io::Error::other("原始路由监听器所有权锁已中毒"))?
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "路由监听器已关闭",
            ));
        }
        refresh_snapshot_consistently(
            &self.identity,
            &self.signal,
            &self.device_shutdown,
            &self.snapshot,
            Some(&self.version),
        )
    }

    fn ensure_available(&self) -> io::Result<()> {
        drop(lock_available_state(&self.signal, &self.device_shutdown)?);
        Ok(())
    }

    /// 立即阻止新的路由刷新并唤醒监听线程；允许业务仍持有此表时调用。
    pub fn request_shutdown(&self) -> io::Result<()> {
        request_route_listener_shutdown(
            &self.signal,
            &self.listener_shutdown,
            &self.shutdown_notified,
        )
    }

    /// 立即取得并完整收束监听运行时，不要求业务先释放共享路由表。
    pub fn shutdown_shared(&self) -> io::Result<()> {
        let mut shutdown_error = None;
        let runtime = match self.runtime.lock() {
            Ok(mut runtime) => runtime.take(),
            Err(error) => {
                append_shutdown_error(
                    &mut shutdown_error,
                    io::Error::other("原始路由监听器所有权锁已中毒"),
                );
                error.into_inner().take()
            }
        };
        if let Some(mut runtime) = runtime {
            if let Err(error) = runtime.shutdown() {
                append_shutdown_error(&mut shutdown_error, error);
            }
        } else if let Err(error) = self.request_shutdown() {
            append_shutdown_error(&mut shutdown_error, error);
        }
        shutdown_error.map_or(Ok(()), Err)
    }

    /// 通过 route_manager 取消监听，唤醒刷新任务并回收两个线程。
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.shutdown_shared()
    }
}

impl Drop for RouteTable {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown_shared() {
            crate::log::error(format_args!("释放原始路由监听器失败：{error}"));
        }
    }
}

/// 共享动态原始路由表句柄；TUN 启停或底层路由表刷新时原子切换并递增路由世代号。
#[derive(Clone)]
pub struct ActiveRouteTable {
    inner: Arc<ActiveRouteTableInner>,
}

struct ActiveRouteTableInner {
    table: ArcSwapOption<RouteTable>,
    route_generation: watch::Sender<u64>,
    bridge_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for ActiveRouteTableInner {
    fn drop(&mut self) {
        if let Some(task) = self
            .bridge_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

impl ActiveRouteTable {
    /// 创建初始为空（系统直连）的动态路由表句柄。
    pub fn new() -> Self {
        let (route_generation, _) = watch::channel(0);
        Self {
            inner: Arc::new(ActiveRouteTableInner {
                table: ArcSwapOption::empty(),
                route_generation,
                bridge_task: Mutex::new(None),
            }),
        }
    }

    /// 使用给定初始路由表创建动态路由表句柄。
    pub fn with_table(table: Arc<RouteTable>) -> Self {
        let active = Self::new();
        active.set(Some(table));
        active
    }

    /// 无锁读取当前生效的原始路由表。
    pub fn load(&self) -> Option<Arc<RouteTable>> {
        self.inner.table.load_full()
    }

    /// 返回当前路由世代号。
    pub fn generation(&self) -> u64 {
        *self.inner.route_generation.borrow()
    }

    /// 订阅路由世代号变化通知，供连接池即时驱逐旧出接口空闲连接。
    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.inner.route_generation.subscribe()
    }

    /// 递增路由世代号并通知全部订阅方。
    pub fn bump_generation(&self) {
        self.inner
            .route_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// 原子替换当前原始路由表并递增路由世代号；若为新表则桥接其物理路由变更版本通知。
    pub fn set(&self, table: Option<Arc<RouteTable>>) {
        if let Some(previous) = self
            .inner
            .bridge_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            previous.abort();
        }

        let version_rx = table.as_ref().map(|table| table.subscribe_version());
        self.inner.table.store(table);
        self.bump_generation();

        if let Some(mut version_rx) = version_rx
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let weak: Weak<ActiveRouteTableInner> = Arc::downgrade(&self.inner);
            let task = handle.spawn(async move {
                while version_rx.changed().await.is_ok() {
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    inner
                        .route_generation
                        .send_modify(|generation| *generation = generation.wrapping_add(1));
                }
            });
            *self
                .inner
                .bridge_task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
        }
    }
}

impl Default for ActiveRouteTable {
    fn default() -> Self {
        Self::new()
    }
}

fn append_shutdown_error(first: &mut Option<io::Error>, next: io::Error) {
    *first = Some(match first.take() {
        Some(previous) => io::Error::new(previous.kind(), format!("{previous}；{next}")),
        None => next,
    });
}

struct ListenerState {
    generation: u64,
    stopping: bool,
    failure: Option<ListenerFailure>,
}

struct ListenerFailure {
    kind: io::ErrorKind,
    message: String,
}

impl From<&io::Error> for ListenerFailure {
    fn from(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

impl ListenerFailure {
    fn to_io_error(&self) -> io::Error {
        io::Error::new(self.kind, format!("路由变化监听失败：{}", self.message))
    }
}

struct ListenerSignal {
    state: Mutex<ListenerState>,
    changed: Condvar,
}

impl ListenerSignal {
    fn new() -> Self {
        Self {
            state: Mutex::new(ListenerState {
                generation: 0,
                stopping: false,
                failure: None,
            }),
            changed: Condvar::new(),
        }
    }
}

struct RouteListenerRuntime {
    shutdown: RouteListenerShutdown,
    shutdown_notified: Arc<AtomicBool>,
    signal: Arc<ListenerSignal>,
    listener_thread: Option<JoinHandle<()>>,
    refresh_thread: Option<JoinHandle<()>>,
}

impl RouteListenerRuntime {
    fn start() -> io::Result<Self> {
        // Linux沿用route_manager原版监听器，Overrun仍被忽略且不在此检测或恢复。
        let listener = RouteManager::listener()?;
        let shutdown = listener.shutdown_handle()?;
        let signal = Arc::new(ListenerSignal::new());
        let listener_signal = Arc::clone(&signal);
        let listener_thread = match thread::Builder::new()
            .name("route-change-listener".to_owned())
            .spawn(move || listen_for_route_changes(listener, listener_signal))
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = shutdown.shutdown();
                return Err(error);
            }
        };

        Ok(Self {
            shutdown,
            shutdown_notified: Arc::new(AtomicBool::new(false)),
            signal,
            listener_thread: Some(listener_thread),
            refresh_thread: None,
        })
    }

    fn start_refresh(
        &mut self,
        identity: platform::tun::Identity,
        snapshot: Arc<RwLock<Arc<RouteSnapshot>>>,
        version: Arc<watch::Sender<u64>>,
        initial_generation: u64,
        device_shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let signal = Arc::clone(&self.signal);
        let handle = thread::Builder::new()
            .name("route-snapshot-refresh".to_owned())
            .spawn(move || {
                refresh_on_route_changes(
                    identity,
                    snapshot,
                    version,
                    signal,
                    initial_generation,
                    device_shutdown,
                );
            })?;
        self.refresh_thread = Some(handle);
        Ok(())
    }

    fn request_shutdown(&self) -> io::Result<()> {
        request_route_listener_shutdown(&self.signal, &self.shutdown, &self.shutdown_notified)
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let mut shutdown_error = self.request_shutdown().err();
        collect_join_result(
            self.listener_thread.take(),
            "路由监听线程",
            &mut shutdown_error,
        );
        collect_join_result(
            self.refresh_thread.take(),
            "路由快照刷新线程",
            &mut shutdown_error,
        );

        match shutdown_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn request_route_listener_shutdown(
    signal: &ListenerSignal,
    shutdown: &RouteListenerShutdown,
    shutdown_notified: &AtomicBool,
) -> io::Result<()> {
    let mut shutdown_error = match signal.state.lock() {
        Ok(mut state) => {
            state.stopping = true;
            None
        }
        Err(_) => Some(io::Error::other("关闭时路由变化代次锁已中毒")),
    };
    signal.changed.notify_all();

    if shutdown_notified
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        && let Err(error) = shutdown.shutdown()
    {
        shutdown_notified.store(false, Ordering::Release);
        if shutdown_error.is_none() {
            shutdown_error = Some(error);
        }
    }
    match shutdown_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

impl Drop for RouteListenerRuntime {
    fn drop(&mut self) {
        if (self.listener_thread.is_some() || self.refresh_thread.is_some())
            && let Err(error) = self.shutdown()
        {
            crate::log::error(format_args!("关闭原始路由监听器失败：{error}"));
        }
    }
}

fn listen_for_route_changes(mut listener: RouteListener, signal: Arc<ListenerSignal>) {
    loop {
        match listener.listen() {
            Ok(_change) => {
                let Ok(mut state) = signal.state.lock() else {
                    crate::log::error(format_args!("路由变化代次锁已中毒，停止监听"));
                    signal.changed.notify_all();
                    return;
                };
                if state.stopping {
                    return;
                }
                state.generation = state.generation.wrapping_add(1);
                signal.changed.notify_all();
            }
            Err(error) if platform::routing::is_duplicate_route_event(&error) => {
                let Ok(mut state) = signal.state.lock() else {
                    crate::log::error(format_args!("路由变化代次锁已中毒，停止监听"));
                    signal.changed.notify_all();
                    return;
                };
                if state.stopping {
                    return;
                }
                state.generation = state.generation.wrapping_add(1);
                crate::log::debug(format_args!(
                    "路由变化通知返回已有路由，刷新原始路由快照并继续监听：{error}"
                ));
                signal.changed.notify_all();
            }
            Err(error) => {
                let Ok(mut state) = signal.state.lock() else {
                    crate::log::error(format_args!("路由监听失败且变化代次锁已中毒：{error}"));
                    signal.changed.notify_all();
                    return;
                };
                if !state.stopping {
                    state.failure = Some(ListenerFailure::from(&error));
                    crate::log::error(format_args!("路由变化监听失败：{error}"));
                }
                signal.changed.notify_all();
                return;
            }
        }
    }
}

fn initialize_snapshot(
    identity: &platform::tun::Identity,
    signal: &ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
    snapshot_store: &RwLock<Arc<RouteSnapshot>>,
    version: Option<&watch::Sender<u64>>,
) -> io::Result<u64> {
    initialize_snapshot_with(signal, device_shutdown, snapshot_store, version, || {
        read_snapshot(identity)
    })
}

fn initialize_snapshot_with<F>(
    signal: &ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
    snapshot_store: &RwLock<Arc<RouteSnapshot>>,
    version: Option<&watch::Sender<u64>>,
    read_current_snapshot: F,
) -> io::Result<u64>
where
    F: FnMut() -> io::Result<RouteSnapshot>,
{
    let (generation, _) = capture_consistent_snapshot_with(
        signal,
        device_shutdown,
        snapshot_store,
        version,
        "读取初始原始路由快照失败",
        read_current_snapshot,
    )?;
    Ok(generation)
}

fn refresh_on_route_changes(
    identity: platform::tun::Identity,
    snapshot_store: Arc<RwLock<Arc<RouteSnapshot>>>,
    version: Arc<watch::Sender<u64>>,
    signal: Arc<ListenerSignal>,
    published_generation: u64,
    device_shutdown: watch::Receiver<bool>,
) {
    refresh_on_route_changes_with(
        snapshot_store,
        Some(version),
        signal,
        published_generation,
        device_shutdown,
        || read_snapshot(&identity),
    );
}

fn refresh_on_route_changes_with<F>(
    snapshot_store: Arc<RwLock<Arc<RouteSnapshot>>>,
    version: Option<Arc<watch::Sender<u64>>>,
    signal: Arc<ListenerSignal>,
    mut published_generation: u64,
    device_shutdown: watch::Receiver<bool>,
    mut read_current_snapshot: F,
) where
    F: FnMut() -> io::Result<RouteSnapshot>,
{
    loop {
        let mut state = match lock_listener_state(&signal) {
            Ok(state) => state,
            Err(error) => {
                crate::log::error(format_args!("等待路由变化失败：{error}"));
                return;
            }
        };
        while state.generation == published_generation && !state.stopping && state.failure.is_none()
        {
            state = match signal.changed.wait(state) {
                Ok(state) => state,
                Err(_) => {
                    crate::log::error(format_args!("等待路由变化时状态锁已中毒"));
                    return;
                }
            };
        }
        if state.stopping {
            return;
        }
        if let Some(error) = &state.failure {
            crate::log::error(format_args!(
                "停止路由快照刷新任务：监听失败：{}",
                error.message
            ));
            return;
        }
        let mut target_generation = state.generation;
        drop(state);

        loop {
            let state = match lock_available_state(&signal, &device_shutdown) {
                Ok(state) => state,
                Err(error) => {
                    crate::log::error(format_args!("停止路由快照刷新任务：{error}"));
                    return;
                }
            };
            if state.generation != target_generation {
                target_generation = state.generation;
                continue;
            }
            drop(state);

            let refreshed = read_current_snapshot();
            let state = match lock_listener_state(&signal) {
                Ok(state) => state,
                Err(error) => {
                    crate::log::error(format_args!("发布路由快照失败：{error}"));
                    return;
                }
            };
            if let Err(error) = check_available_state(&state, &device_shutdown) {
                crate::log::error(format_args!("停止路由快照刷新任务：{error}"));
                return;
            }
            if state.generation != target_generation {
                target_generation = state.generation;
                continue;
            }

            match refreshed {
                Ok(refreshed) => {
                    match snapshot_store.write() {
                        Ok(mut current) => *current = Arc::new(refreshed),
                        Err(_) => {
                            crate::log::error(format_args!("路由快照写入锁已中毒，未发布新快照"));
                            return;
                        }
                    }
                    if let Some(version) = version.as_ref() {
                        bump_version(version);
                    }
                    published_generation = target_generation;
                }
                Err(error) => {
                    crate::log::error(format_args!("路由变化后重读原始路由快照失败：{error}"));
                    published_generation = target_generation;
                }
            }
            break;
        }
    }
}

fn refresh_snapshot_consistently(
    identity: &platform::tun::Identity,
    signal: &ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
    snapshot_store: &RwLock<Arc<RouteSnapshot>>,
    version: Option<&watch::Sender<u64>>,
) -> io::Result<Arc<RouteSnapshot>> {
    refresh_snapshot_consistently_with(signal, device_shutdown, snapshot_store, version, || {
        read_snapshot(identity)
    })
}

fn refresh_snapshot_consistently_with<F>(
    signal: &ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
    snapshot_store: &RwLock<Arc<RouteSnapshot>>,
    version: Option<&watch::Sender<u64>>,
    read_current_snapshot: F,
) -> io::Result<Arc<RouteSnapshot>>
where
    F: FnMut() -> io::Result<RouteSnapshot>,
{
    let (_, snapshot) = capture_consistent_snapshot_with(
        signal,
        device_shutdown,
        snapshot_store,
        version,
        "手动重读原始路由快照失败",
        read_current_snapshot,
    )?;
    Ok(snapshot)
}

fn capture_consistent_snapshot_with<F>(
    signal: &ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
    snapshot_store: &RwLock<Arc<RouteSnapshot>>,
    version: Option<&watch::Sender<u64>>,
    error_context: &str,
    mut read_current_snapshot: F,
) -> io::Result<(u64, Arc<RouteSnapshot>)>
where
    F: FnMut() -> io::Result<RouteSnapshot>,
{
    loop {
        let generation = lock_available_state(signal, device_shutdown)?.generation;
        let snapshot = read_current_snapshot();
        let state = lock_available_state(signal, device_shutdown)?;
        if state.generation != generation {
            continue;
        }
        let snapshot = match snapshot {
            Ok(snapshot) => Arc::new(snapshot),
            Err(error) => {
                crate::log::error(format_args!("{error_context}：{error}"));
                return Err(error);
            }
        };
        let mut current = snapshot_store
            .write()
            .map_err(|_| io::Error::other("路由快照写入锁已中毒"))?;
        *current = Arc::clone(&snapshot);
        if let Some(version) = version {
            bump_version(version);
        }
        return Ok((generation, snapshot));
    }
}

fn bump_version(version: &watch::Sender<u64>) {
    version.send_modify(|value| *value = value.wrapping_add(1));
}

fn lock_listener_state(
    signal: &ListenerSignal,
) -> io::Result<std::sync::MutexGuard<'_, ListenerState>> {
    signal
        .state
        .lock()
        .map_err(|_| io::Error::other("路由变化代次锁已中毒"))
}

fn lock_available_state<'a>(
    signal: &'a ListenerSignal,
    device_shutdown: &watch::Receiver<bool>,
) -> io::Result<std::sync::MutexGuard<'a, ListenerState>> {
    let state = lock_listener_state(signal)?;
    check_available_state(&state, device_shutdown)?;
    Ok(state)
}

fn check_available_state(
    state: &ListenerState,
    device_shutdown: &watch::Receiver<bool>,
) -> io::Result<()> {
    if let Some(error) = &state.failure {
        return Err(error.to_io_error());
    }
    device_shutdown_error(device_shutdown)?;
    if state.stopping {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "路由监听器已关闭",
        ));
    }
    Ok(())
}

fn device_shutdown_error(device_shutdown: &watch::Receiver<bool>) -> io::Result<()> {
    if *device_shutdown.borrow() || device_shutdown.has_changed().is_err() {
        return Err(crate::tun::cancelled_error());
    }
    Ok(())
}

fn collect_join_result(
    thread: Option<JoinHandle<()>>,
    thread_name: &str,
    first_error: &mut Option<io::Error>,
) {
    if let Some(thread) = thread
        && thread.join().is_err()
        && first_error.is_none()
    {
        *first_error = Some(io::Error::other(format!("{thread_name}异常退出")));
    }
}

fn try_route_candidates_with_scope<F>(
    routes: &[Route],
    destination: &IpAddr,
    default_only: bool,
    required_interface: Option<u32>,
    mut resolve_interface: F,
) -> (Option<u32>, Option<io::Error>)
where
    F: FnMut(&Route) -> io::Result<u32>,
{
    let mut candidates = routes
        .iter()
        .filter(|route| {
            route.contains(destination)
                && (route.prefix() == 0) == default_only
                && route_is_forwarding_candidate(route)
                && required_interface.is_none_or(|index| {
                    route
                        .if_index()
                        .is_none_or(|route_index| route_index == index)
                })
        })
        .collect::<Vec<_>>();
    // 使用 Route 比较器排序；稳定排序让 macOS 同前缀路由保留读取顺序。
    candidates.sort_by(|left, right| right.cmp(left));

    let mut last_error = None;
    for route in candidates {
        match resolve_interface(route) {
            Ok(interface) if required_interface.is_none_or(|index| interface == index) => {
                return (Some(interface), None);
            }
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
    }
    (None, last_error)
}

// 链路本地 IPv6 地址的非零 scope_id 表示必须使用的接口索引。
fn socket_scope_interface(destination: SocketAddr) -> Option<u32> {
    match destination {
        SocketAddr::V6(address)
            if address.ip().is_unicast_link_local() && address.scope_id() != 0 =>
        {
            Some(address.scope_id())
        }
        _ => None,
    }
}

fn route_is_forwarding_candidate(route: &Route) -> bool {
    platform::routing::route_is_forwarding_candidate(route)
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;

fn read_snapshot(identity: &platform::tun::Identity) -> io::Result<RouteSnapshot> {
    let routes = read_routes()?;
    // 用设备持有的实际身份剔除本会话接口，保留其他 TUN/VPN 的路由。
    Ok(RouteSnapshot::from_routes(
        platform::routing::filter_session_routes(routes, identity),
    ))
}

fn read_routes() -> io::Result<Vec<Route>> {
    platform::routing::list_routes()
}
