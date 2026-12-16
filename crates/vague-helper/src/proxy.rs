use std::io;

use vague_core::inbound::http_proxy::{HttpProxyServer, HttpProxyStopHandle};
use vague_core::pipeline::CorePipeline;
#[cfg(test)]
use vague_core::routing::{RoutingMode, RoutingPaths};
use vague_core::{ProxyListenerConfig, SsProxyConfig};

use super::DataPlaneSnapshot;

/// 系统代理入口当前可观察到的就绪状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SystemProxyReadiness {
    Disabled,
    Starting,
    Running,
    CoreUnavailable,
    Closed,
}

#[derive(Clone)]
struct ListenerInput {
    listener: ProxyListenerConfig,
    ss: SsProxyConfig,
}

impl ListenerInput {
    fn from_snapshot(snapshot: &DataPlaneSnapshot) -> Option<Self> {
        let proxy = &snapshot.system_proxy;
        proxy.enabled.then(|| Self {
            listener: ProxyListenerConfig::new(
                proxy.allow_lan,
                proxy.bind_address.clone(),
                proxy.port,
            ),
            ss: SsProxyConfig::with_user_psks(
                snapshot.ss_proxy.endpoint,
                snapshot.ss_proxy.password.clone(),
                snapshot.ss_proxy.user_psks.clone(),
            ),
        })
    }

    fn same_as(&self, other: &Self) -> bool {
        self.listener == other.listener && self.ss == other.ss
    }
}

struct ActiveListener {
    #[cfg_attr(not(test), allow(dead_code))]
    input: ListenerInput,
    server: HttpProxyServer,
}

/// 网络模块进程中的系统代理入口所有者；基于共享 `CorePipeline` 启动和收束 `HttpProxyServer`。
pub(crate) struct SystemProxyListener {
    pipeline: CorePipeline,
    desired: Option<ListenerInput>,
    active: Option<ActiveListener>,
    core_available: bool,
    closed: bool,
}

impl SystemProxyListener {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join("vague_helper_proxy_standalone");
        Self::with_pipeline(CorePipeline::new(
            RoutingPaths::from_data_dir(&dir),
            RoutingMode::Rule,
        ))
    }

    pub(crate) fn with_pipeline(pipeline: CorePipeline) -> Self {
        Self {
            pipeline,
            desired: None,
            active: None,
            core_available: true,
            closed: false,
        }
    }

    /// 按完整通用快照启动、更新或停用系统代理入口。
    ///
    /// 成功返回时，启用入口已完成 TCP 绑定；禁用时已立即停接入并强关现有流。
    pub(crate) async fn apply_snapshot(
        &mut self,
        snapshot: &DataPlaneSnapshot,
    ) -> io::Result<SystemProxyReadiness> {
        if self.closed {
            return Err(closed_error());
        }

        self.core_available = true;
        let next = ListenerInput::from_snapshot(snapshot);
        let unchanged = match (&self.desired, &next) {
            (None, None) => true,
            (Some(current), Some(next)) => current.same_as(next),
            _ => false,
        };
        if next.is_none() {
            self.desired = None;
            self.stop_active_async().await;
            return Ok(self.readiness());
        }

        if unchanged && self.active.is_some() {
            return Ok(self.readiness());
        }

        let previous = self.desired.clone();
        self.desired = next;
        self.stop_active_async().await;
        if let Err(error) = self.start_desired().await {
            return Err(self.restore_previous(previous, error).await);
        }
        Ok(self.readiness())
    }

    /// 在核心故障事件上标记核心不可用，先停接入再由共享管线强关相关 SS 流。
    pub(crate) fn core_unavailable(&mut self) -> SystemProxyReadiness {
        if self.closed {
            return SystemProxyReadiness::Closed;
        }
        self.core_available = false;
        self.pipeline.mark_core_unavailable();
        self.stop_active();
        self.readiness()
    }

    /// 立即停接入并强关当前 HTTP 代理服务器；共享管线生命周期由上层协调器收束。
    pub(crate) fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.desired = None;
        self.core_available = false;
        self.stop_active();
    }

    pub(crate) fn readiness(&self) -> SystemProxyReadiness {
        if self.closed {
            SystemProxyReadiness::Closed
        } else if self.desired.is_none() {
            SystemProxyReadiness::Disabled
        } else if !self.core_available {
            SystemProxyReadiness::CoreUnavailable
        } else if self.active.is_some() {
            SystemProxyReadiness::Running
        } else {
            SystemProxyReadiness::Starting
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        matches!(
            self.readiness(),
            SystemProxyReadiness::Disabled | SystemProxyReadiness::Running
        )
    }

    pub(crate) fn active_stop_handle(&self) -> Option<HttpProxyStopHandle> {
        self.active
            .as_ref()
            .map(|active| active.server.stop_handle())
    }

    async fn start_desired(&mut self) -> io::Result<()> {
        let Some(input) = self.desired.as_ref() else {
            return Ok(());
        };
        let _ = self
            .pipeline
            .update_ss_proxy(input.ss.clone())
            .map_err(|error| io::Error::other(format!("更新共享核心 SS 出站配置失败：{error}")))?;
        let server = HttpProxyServer::start(input.listener.clone(), self.pipeline.clone())
            .await
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("启动系统代理入口绑定端口失败：{error}"),
                )
            })?;
        self.active = Some(ActiveListener {
            input: ListenerInput {
                listener: input.listener.clone(),
                ss: input.ss.clone(),
            },
            server,
        });
        Ok(())
    }

    async fn restore_previous(
        &mut self,
        previous: Option<ListenerInput>,
        error: io::Error,
    ) -> io::Error {
        self.desired = previous;
        if self.desired.is_some()
            && let Err(restore_error) = self.start_desired().await
        {
            return io::Error::new(
                error.kind(),
                format!("{error}；恢复原系统代理监听器失败：{restore_error}"),
            );
        }
        error
    }

    fn stop_active(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.server.stop();
        }
    }

    async fn stop_active_async(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.server.stop_and_wait().await;
        }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "系统代理入口已关闭")
}

#[cfg(test)]
#[path = "proxy_test.rs"]
mod tests;
