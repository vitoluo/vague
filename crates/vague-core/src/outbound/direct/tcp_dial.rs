use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::{DirectConnectError, DirectMode};

#[cfg(test)]
pub(super) const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
#[cfg(not(test))]
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

fn merge_dial_error(
    current: Option<DirectConnectError>,
    next: DirectConnectError,
) -> DirectConnectError {
    if matches!(
        next,
        DirectConnectError::Cancelled(_) | DirectConnectError::ConnectTimeout(_)
    ) {
        return next;
    }
    match (current, next) {
        (
            Some(prev @ DirectConnectError::ConnectFailed(_)),
            DirectConnectError::InvalidOrLocal(_),
        )
        | (Some(prev), DirectConnectError::DnsFailed(_)) => prev,
        (_, err) => err,
    }
}

fn split_family_candidates(addrs: Vec<SocketAddr>) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let Some(first) = addrs.first().copied() else {
        return (Vec::new(), Vec::new());
    };
    let primary_is_v4 = first.is_ipv4();
    let mut primary = Vec::new();
    let mut fallback = Vec::new();
    for addr in addrs {
        if addr.is_ipv4() == primary_is_v4 {
            primary.push(addr);
        } else {
            fallback.push(addr);
        }
    }
    (primary, fallback)
}

pub(super) async fn dial_candidate_addrs(
    mode: &DirectMode,
    addrs: Vec<SocketAddr>,
    dial_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    dial_candidate_addrs_with(
        addrs,
        dial_deadline,
        cancel,
        HAPPY_EYEBALLS_DELAY,
        |addr, deadline, mut cancel_rx| {
            let mode = mode.clone();
            async move { connect_tcp_addr_detailed(&mode, addr, deadline, &mut cancel_rx).await }
        },
    )
    .await
}

async fn dial_family_addrs_with<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    dial_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    dial_one: &F,
) -> Result<T, DirectConnectError>
where
    F: Fn(SocketAddr, Instant, watch::Receiver<bool>) -> Fut,
    Fut: std::future::Future<Output = Result<T, DirectConnectError>>,
{
    let mut last_error: Option<DirectConnectError> = None;
    for addr in addrs {
        if *cancel.borrow() {
            return Err(DirectConnectError::Cancelled(cancelled_error()));
        }
        match dial_one(addr, dial_deadline, cancel.clone()).await {
            Ok(stream) => return Ok(stream),
            Err(
                err @ (DirectConnectError::Cancelled(_) | DirectConnectError::ConnectTimeout(_)),
            ) => return Err(err),
            Err(err) => {
                last_error = Some(merge_dial_error(last_error, err));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        DirectConnectError::DnsFailed(io::Error::new(
            io::ErrorKind::NotFound,
            "直连出站缺少可用目标地址",
        ))
    }))
}

pub(super) async fn dial_candidate_addrs_with<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    dial_deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
    fallback_delay: Duration,
    dial_one: F,
) -> Result<T, DirectConnectError>
where
    F: Fn(SocketAddr, Instant, watch::Receiver<bool>) -> Fut,
    Fut: std::future::Future<Output = Result<T, DirectConnectError>>,
{
    if *cancel.borrow() {
        return Err(DirectConnectError::Cancelled(cancelled_error()));
    }
    let (primary, fallback) = split_family_candidates(addrs);
    if fallback.is_empty() {
        return dial_family_addrs_with(primary, dial_deadline, cancel, &dial_one).await;
    }

    let (branch_cancel_tx, primary_cancel_rx) = watch::channel(false);
    let mut primary_cancel = primary_cancel_rx.clone();
    let mut fallback_cancel = primary_cancel_rx;
    let primary_fut = dial_family_addrs_with(primary, dial_deadline, &mut primary_cancel, &dial_one);
    tokio::pin!(primary_fut);

    let delay = tokio::time::sleep(fallback_delay);
    tokio::pin!(delay);

    let primary_error = tokio::select! {
        biased;
        _ = cancel.changed() => {
            branch_cancel_tx.send_replace(true);
            return Err(DirectConnectError::Cancelled(cancelled_error()));
        }
        res = &mut primary_fut => match res {
            Ok(stream) => return Ok(stream),
            Err(err @ DirectConnectError::Cancelled(_)) => return Err(err),
            Err(err) => Some(err),
        },
        _ = &mut delay => None,
    };

    if let Some(primary_err) = primary_error {
        let fallback_fut =
            dial_family_addrs_with(fallback, dial_deadline, &mut fallback_cancel, &dial_one);
        tokio::pin!(fallback_fut);
        return tokio::select! {
            biased;
            _ = cancel.changed() => {
                branch_cancel_tx.send_replace(true);
                Err(DirectConnectError::Cancelled(cancelled_error()))
            }
            res = &mut fallback_fut => match res {
                Ok(stream) => Ok(stream),
                Err(fallback_err) => Err(merge_dial_error(Some(primary_err), fallback_err)),
            }
        };
    }

    let fallback_fut =
        dial_family_addrs_with(fallback, dial_deadline, &mut fallback_cancel, &dial_one);
    tokio::pin!(fallback_fut);
    let mut primary_done: Option<DirectConnectError> = None;
    let mut fallback_done: Option<DirectConnectError> = None;

    loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => {
                branch_cancel_tx.send_replace(true);
                return Err(DirectConnectError::Cancelled(cancelled_error()));
            }
            res = &mut primary_fut, if primary_done.is_none() => match res {
                Ok(stream) => {
                    branch_cancel_tx.send_replace(true);
                    return Ok(stream);
                }
                Err(err) => primary_done = Some(err),
            },
            res = &mut fallback_fut, if fallback_done.is_none() => match res {
                Ok(stream) => {
                    branch_cancel_tx.send_replace(true);
                    return Ok(stream);
                }
                Err(err) => fallback_done = Some(err),
            },
        }
        if primary_done.is_some() && fallback_done.is_some() {
            break;
        }
    }
    let merged = match (primary_done, fallback_done) {
        (Some(p_err), Some(f_err)) => merge_dial_error(Some(p_err), f_err),
        (Some(err), None) | (None, Some(err)) => err,
        (None, None) => DirectConnectError::DnsFailed(io::Error::new(
            io::ErrorKind::NotFound,
            "直连出站缺少可用目标地址",
        )),
    };
    Err(merged)
}

async fn connect_tcp_addr_detailed(
    mode: &DirectMode,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    let socket = create_tcp_socket_for_mode(mode, destination)?;
    connect_nonblocking_socket_detailed(socket, destination, deadline, cancel).await
}

fn create_tcp_socket_for_mode(
    mode: &DirectMode,
    destination: SocketAddr,
) -> Result<socket2::Socket, DirectConnectError> {
    let bound_table = match mode {
        DirectMode::System => None,
        DirectMode::BoundInterface(route_table) => Some(Arc::clone(route_table)),
        DirectMode::Dynamic(active_routes) => active_routes.load(),
    };
    match bound_table {
        None => {
            let domain = if destination.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(DirectConnectError::InvalidOrLocal)
        }
        Some(route_table) => route_table
            .create_tcp_socket(destination)
            .map_err(DirectConnectError::InvalidOrLocal),
    }
}

#[cfg(test)]
pub(crate) async fn connect_nonblocking_socket(
    socket: socket2::Socket,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<TcpStream> {
    connect_nonblocking_socket_detailed(socket, destination, deadline, cancel)
        .await
        .map_err(DirectConnectError::into_io_error)
}

/// 为出站 TCP 套接字配置 `TCP_NODELAY` 与保活参数（`idle=60s`、`interval=15s`、`retries=3`）。
pub(crate) fn configure_outbound_tcp_socket(socket: &socket2::Socket) -> io::Result<()> {
    socket.set_tcp_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    #[cfg(windows)]
    {
        let keepalive_with_retries = keepalive.clone().with_retries(3);
        if let Err(error) = socket.set_tcp_keepalive(&keepalive_with_retries) {
            crate::log::warning(format_args!(
                "设置出站 TCP keepalive retries 失败，降级忽略 retries：{error}"
            ));
            socket.set_tcp_keepalive(&keepalive)?;
        }
    }
    #[cfg(not(windows))]
    {
        let keepalive = keepalive.with_retries(3);
        socket.set_tcp_keepalive(&keepalive)?;
    }
    Ok(())
}

pub(crate) async fn connect_nonblocking_socket_detailed(
    socket: socket2::Socket,
    destination: SocketAddr,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, DirectConnectError> {
    if *cancel.borrow() {
        return Err(DirectConnectError::Cancelled(cancelled_error()));
    }
    configure_outbound_tcp_socket(&socket).map_err(DirectConnectError::InvalidOrLocal)?;
    socket
        .set_nonblocking(true)
        .map_err(DirectConnectError::InvalidOrLocal)?;
    match socket.connect(&socket2::SockAddr::from(destination)) {
        Ok(()) => {}
        Err(error) if connect_is_pending(&error) => {}
        Err(error) => return Err(DirectConnectError::ConnectFailed(error)),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream).map_err(DirectConnectError::InvalidOrLocal)?;
    wait_socket_connected(&stream, deadline, cancel).await?;
    Ok(stream)
}

async fn wait_socket_connected(
    stream: &TcpStream,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), DirectConnectError> {
    let connected = async {
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        stream.peer_addr().map(|_| ())
    };
    let wait = timeout_at(deadline, connected);
    tokio::pin!(wait);
    tokio::select! {
        biased;
        _ = cancel.changed() => Err(DirectConnectError::Cancelled(cancelled_error())),
        result = &mut wait => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DirectConnectError::ConnectFailed(error)),
            Err(_) => Err(DirectConnectError::ConnectTimeout(io::Error::new(
                io::ErrorKind::TimedOut,
                "直连 TCP 连接超时",
            ))),
        },
    }
}

fn connect_is_pending(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(unix)]
    if error
        .raw_os_error()
        .is_some_and(|code| code == libc::EINPROGRESS || code == libc::EALREADY)
    {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10035..=10037)) {
        return true;
    }
    false
}

pub(super) fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "直连出站连接已取消")
}
