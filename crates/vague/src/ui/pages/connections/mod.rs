// 连接页模块：追踪事件记录器、排序筛选状态与虚拟化列表视图导出。

mod projection;
mod state;
mod table;
mod view;

pub(crate) use state::{ConnectionsRecorder, start_recorder};
pub(crate) use view::ConnectionsPageView;

#[cfg(test)]
#[path = "connections_test.rs"]
mod tests;
