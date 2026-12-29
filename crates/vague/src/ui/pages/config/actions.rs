// 配置页操作状态辅助：单飞忙碌态管理。

use crate::ui::bridge;

use super::SharedConfigState;

pub(super) fn begin_operation(state: &SharedConfigState) -> bool {
    let mut view = bridge::lock_unpoisoned(state);
    if view.busy {
        return false;
    }
    view.busy = true;
    true
}

pub(super) fn finish_operation_state(state: &SharedConfigState) {
    bridge::lock_unpoisoned(state).busy = false;
}
