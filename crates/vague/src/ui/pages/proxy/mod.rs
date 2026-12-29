// 代理页模块：策略组折叠展开、节点切换、延迟测速与探测组显隐同步。

mod actions;
mod delay;
mod probe_sync;
mod state;
mod view;

pub(crate) use state::{SharedProxyState, new_state};
pub(crate) use view::ProxyPageView;

#[cfg(test)]
#[path = "proxy_test.rs"]
mod tests;
