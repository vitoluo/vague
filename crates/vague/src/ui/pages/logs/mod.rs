// 日志页模块：50ms 防抖记录器、级别/关键字筛选与虚拟化视图导出。

mod state;
mod view;

pub(crate) use state::{LogsRecorder, start_recorder};
pub(crate) use view::LogsPageView;

#[cfg(test)]
#[path = "logs_test.rs"]
mod tests;
