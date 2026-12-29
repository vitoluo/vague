use std::{future::Future, io, sync::Arc};

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};

use super::origin::{OriginConnection, wait_optional_watch};
use super::session::HttpSession;
use crate::pipeline::ManagedTcpStream;
use crate::tracker::ConnectionGuard;

pub(super) struct TunnelTracker {
    pub(super) active: watch::Sender<usize>,
}

struct TunnelDone(Arc<TunnelTracker>);

impl Drop for TunnelDone {
    fn drop(&mut self) {
        self.0
            .active
            .send_modify(|active| *active = active.saturating_sub(1));
    }
}

impl HttpSession {
    pub(super) async fn spawn_close_after_body(
        &self,
        origin: OriginConnection,
        close_receiver: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.state.lock().await.tasks.spawn(async move {
            let _ = close_receiver.await;
            origin.close().await
        });
    }

    pub(super) async fn spawn_tunnel<F>(&self, task: F)
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let tracker = Arc::clone(&self.tunnels);
        tracker
            .active
            .send_modify(|active| *active = active.saturating_add(1));
        let flow_id = crate::flow_log::current_flow_id();
        self.state.lock().await.tasks.spawn(async move {
            let _done = TunnelDone(tracker);
            match flow_id {
                Some(id) => crate::flow_log::scope_flow_id(id, task).await,
                None => task.await,
            }
        });
    }

    pub(super) async fn wait_for_tunnels(&self, shutdown: &mut watch::Receiver<bool>) {
        let mut active = self.tunnels.active.subscribe();
        while *active.borrow() != 0 {
            if *shutdown.borrow() {
                self.request_cancel();
                return;
            }
            tokio::select! {
                changed = active.changed() => {
                    if changed.is_err() { return; }
                }
                changed = shutdown.changed() => {
                    let _ = changed;
                    self.request_cancel();
                    return;
                }
            }
        }
    }
}

pub(super) async fn relay_tunnel<C, U>(
    mut client: C,
    mut upstream: U,
    mut cancel: watch::Receiver<bool>,
    mut tracker_cancel: Option<watch::Receiver<bool>>,
    mut force_close: watch::Receiver<bool>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if *cancel.borrow()
        || tracker_cancel.as_ref().is_some_and(|rx| *rx.borrow())
        || *force_close.borrow()
    {
        return;
    }
    let transfer = crate::relay::relay_bidirectional(&mut client, &mut upstream);
    tokio::pin!(transfer);
    tokio::select! {
        biased;
        _ = cancel.changed() => {}
        _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => {}
        _ = force_close.changed() => {}
        result = &mut transfer => {
            if let Err(error) = result {
                crate::flow_log::log_io_error(
                    crate::flow_log::current_flow_id(),
                    "HTTP隧道转发",
                    "-",
                    &error,
                    *cancel.borrow(),
                );
            }
        }
    }
}

pub(super) async fn run_connect_tunnel(
    client_upgrade: OnUpgrade,
    mut managed: ManagedTcpStream,
    direct_probe_deadline: Option<tokio::time::Instant>,
    replay_ctx: Option<crate::pipeline::TcpReplayContext>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let has_replay = direct_probe_deadline.is_some() && replay_ctx.is_some();
    let mut tracker_cancel = managed.guard().map(ConnectionGuard::cancel_signal);
    let mut force_close = managed.cancel_signal();
    let upgraded = if *cancel.borrow() || (!has_replay && managed.is_cancelled()) {
        None
    } else if has_replay {
        tokio::select! {
            biased;
            _ = cancel.changed() => None,
            result = client_upgrade => result.ok(),
        }
    } else {
        tokio::select! {
            biased;
            _ = cancel.changed() => None,
            _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => None,
            _ = force_close.changed() => None,
            result = client_upgrade => result.ok(),
        }
    };
    let was_upgraded = upgraded.is_some();
    if let Some(client) = upgraded {
        if let (Some(probe_deadline), Some(ctx)) = (direct_probe_deadline, replay_ctx) {
            let outcome = crate::pipeline::relay_with_ttfb_replay(
                TokioIo::new(client),
                managed,
                Vec::new(),
                probe_deadline,
                ctx,
                cancel,
            )
            .await;
            return match outcome.io_error {
                Some(err) if !outcome.stopped => Err(err),
                _ => Ok(()),
            };
        }
        relay_tunnel(
            TokioIo::new(client),
            &mut managed,
            cancel.clone(),
            tracker_cancel,
            force_close,
        )
        .await;
    }
    if !was_upgraded || *cancel.borrow() || managed.is_cancelled() {
        managed.disarm_probe_verify();
    }
    managed.close_now()
}

pub(super) async fn run_http_upgrade(
    client_upgrade: OnUpgrade,
    upstream_upgrade: OnUpgrade,
    origin: OriginConnection,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut tracker_cancel = origin.guard.as_ref().map(ConnectionGuard::cancel_signal);
    let mut force_close = origin.force_close.subscribe();
    let upgraded = if *cancel.borrow()
        || tracker_cancel.as_ref().is_some_and(|rx| *rx.borrow())
        || *force_close.borrow()
    {
        None
    } else {
        tokio::select! {
            biased;
            _ = cancel.changed() => None,
            _ = wait_optional_watch(&mut tracker_cancel), if tracker_cancel.is_some() => None,
            _ = force_close.changed() => None,
            result = async { tokio::try_join!(client_upgrade, upstream_upgrade) } => result.ok(),
        }
    };
    if let Some((client, upstream)) = upgraded {
        relay_tunnel(
            TokioIo::new(client),
            TokioIo::new(upstream),
            cancel,
            tracker_cancel,
            force_close,
        )
        .await;
    }
    origin.close_cancelled().await
}

#[cfg(test)]
#[path = "tunnel_test.rs"]
mod tests;
