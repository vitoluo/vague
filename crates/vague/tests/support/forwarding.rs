#![allow(dead_code)]

use super::*;

#[derive(Clone)]
#[doc(hidden)]
pub struct TestForwardingLease {
    snapshot: ControllerSnapshot,
    client: vague_core::SsProxyClient,
    outbound: vague_core::outbound::SsOutbound,
}

impl TestForwardingLease {
    pub fn capture() -> std::io::Result<Self> {
        let snapshot = get_controller_snapshot()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::NotConnected, "核心快照不可用"))?
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "核心快照未就绪")
            })?;
        let mut events = subscribe_runtime_snapshot_events();
        if !snapshot.is_current() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "核心快照已失效",
            ));
        }
        let client = vague_core::SsProxyClient::new(vague_core::SsProxyConfig::with_user_psks(
            snapshot.listener_endpoint(),
            snapshot.listener_password().to_owned(),
            snapshot.listener_user_psks(),
        ))?;
        let outbound = vague_core::outbound::SsOutbound::from_client(client.clone());
        let observer = client.clone();
        let watched_snapshot = snapshot.clone();
        let mut stopped = client.stopped();
        crate::runtime::spawn_task(async move {
            loop {
                if !watched_snapshot.is_current() {
                    observer.stop();
                    break;
                }
                tokio::select! {
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() { break; }
                    }
                    event = events.recv() => {
                        match event {
                            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                if !watched_snapshot.is_current() {
                                    observer.stop();
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                observer.stop();
                                break;
                            }
                        }
                    }
                }
            }
        });
        Ok(Self {
            snapshot,
            client,
            outbound,
        })
    }

    pub fn is_current(&self) -> bool {
        self.snapshot.is_current()
    }

    pub fn ss_client(&self) -> &vague_core::SsProxyClient {
        &self.client
    }

    pub fn ss_outbound(&self) -> &vague_core::outbound::SsOutbound {
        &self.outbound
    }
}

pub async fn wait_for_ss_client_stop(client: &vague_core::SsProxyClient) -> Result<(), String> {
    let mut stopped = client.stopped();
    if *stopped.borrow() {
        return Ok(());
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !*stopped.borrow() {
            stopped
                .changed()
                .await
                .map_err(|_| "SS客户端停止信号通道已关闭".to_string())?;
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "等待SS客户端停止超时".to_string())?
}
