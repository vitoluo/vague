use std::sync::OnceLock;
use tokio::sync::watch;

static OUTBOUND_MODE: OnceLock<watch::Sender<(CoreState, String)>> = OnceLock::new();
static SYSTEM_PROXY: OnceLock<watch::Sender<bool>> = OnceLock::new();
static TUN_PROXY: OnceLock<watch::Sender<bool>> = OnceLock::new();
static CORE_STATE: OnceLock<watch::Sender<CoreState>> = OnceLock::new();

pub(crate) type CoreRevision = (u64, u64);

/// 核心生命周期状态及会话代次。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CoreState {
    pub(crate) running: bool,
    pub(crate) generation: u64,
    pub(crate) config_version: u64,
}

impl CoreState {
    pub(crate) fn revision(self) -> CoreRevision {
        (self.generation, self.config_version)
    }

    pub(crate) fn same_lifecycle(self, other: Self) -> bool {
        self.running == other.running && self.generation == other.generation
    }

    pub(crate) fn is_current(self) -> bool {
        *core_state_sender().borrow() == self
            && (!self.running || crate::clash::core::is_revision_current(self.revision()))
    }

    pub(crate) fn accepts_revision(self, event_revision: CoreRevision) -> bool {
        self.running && self.revision() == event_revision && self.is_current()
    }
}

fn outbound_mode_sender() -> &'static watch::Sender<(CoreState, String)> {
    OUTBOUND_MODE.get_or_init(|| watch::channel((CoreState::default(), String::new())).0)
}

fn system_proxy_sender() -> &'static watch::Sender<bool> {
    SYSTEM_PROXY.get_or_init(|| watch::channel(false).0)
}

fn tun_proxy_sender() -> &'static watch::Sender<bool> {
    TUN_PROXY.get_or_init(|| watch::channel(false).0)
}

fn core_state_sender() -> &'static watch::Sender<CoreState> {
    CORE_STATE.get_or_init(|| watch::channel(CoreState::default()).0)
}

/// 订阅出站模式状态。
pub(crate) fn subscribe_outbound_mode() -> watch::Receiver<(CoreState, String)> {
    outbound_mode_sender().subscribe()
}

/// 订阅系统代理状态。
pub(crate) fn subscribe_system_proxy() -> watch::Receiver<bool> {
    system_proxy_sender().subscribe()
}

/// 订阅 TUN 代理状态。
pub(crate) fn subscribe_tun_proxy() -> watch::Receiver<bool> {
    tun_proxy_sender().subscribe()
}

/// 订阅核心生命周期状态。
pub(crate) fn subscribe_core_state() -> watch::Receiver<CoreState> {
    core_state_sender().subscribe()
}

/// 发布出站模式变化事件。
pub(crate) fn publish_outbound_mode(mode: &str, core_state: CoreState) {
    outbound_mode_sender().send_replace((core_state, mode.to_string()));
}

/// 发布系统代理状态。
pub(crate) fn publish_system_proxy(enabled: bool) {
    system_proxy_sender().send_replace(enabled);
}

/// 发布 TUN 代理状态。
pub(crate) fn publish_tun_proxy(enabled: bool) {
    tun_proxy_sender().send_replace(enabled);
}

/// 发布核心生命周期状态。
pub(crate) fn publish_core_state(running: bool, generation: u64, config_version: u64) {
    core_state_sender().send_replace(CoreState {
        running,
        generation,
        config_version,
    });
}

#[cfg(test)]
#[path = "event_test.rs"]
mod tests;
