// 配置页模块：配置源列表、增删改查、拖拽/上移下移排序、并发更新与运行配置预览。

mod actions;
mod card;
mod dialogs;
mod persistence;
mod probe;
mod snapshot;
mod view;

use std::path::PathBuf;

use crate::service::source::{SharedSourceListState, new_list_state};

pub(crate) type SharedConfigState = SharedSourceListState;

pub(crate) fn new_state(root: PathBuf) -> SharedConfigState {
    new_list_state(root)
}

pub(crate) use view::ConfigPageView;

#[cfg(test)]
#[path = "config_test/mod.rs"]
mod tests;
