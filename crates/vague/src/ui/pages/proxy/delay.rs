// 代理组与单节点延迟测试状态更新（单次遍历定位，避免二次扫描）。

use std::collections::HashMap;

use crate::clash::api::ApiError;
use crate::event::CoreState;
use crate::ui::bridge;

use super::state::{LatencyState, ProxyViewState, SharedProxyState, next_token};

pub(super) fn begin_group_delay_test(
    state: &SharedProxyState,
    group_index: usize,
) -> Option<(String, String, u64, CoreState)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = bridge::lock_unpoisoned(state);
    if view.groups.get(group_index)?.testing {
        return None;
    }
    let token = next_token(&mut view);
    let group = view.groups.get_mut(group_index)?;
    group.testing = true;
    group.test_token = token;
    for node in &mut group.nodes {
        node.latency = 0;
        node.latency_state = LatencyState::Testing;
        node.operation_token = token;
        node.result_override = true;
    }
    Some((group.name.clone(), group.test_url.clone(), token, core_state))
}

pub(super) fn finish_group_delay_test(
    view: &mut ProxyViewState,
    group_name: &str,
    token: u64,
    result: Result<HashMap<String, u16>, ApiError>,
) -> bool {
    let Some((_, group)) = view
        .groups
        .iter_mut()
        .enumerate()
        .find(|(_, g)| g.name == group_name)
    else {
        return false;
    };
    if group.test_token != token {
        return false;
    }
    for node in &mut group.nodes {
        if node.operation_token != token {
            continue;
        }
        match result.as_ref().ok().and_then(|d| d.get(&node.name).copied()) {
            Some(delay) if delay > 0 => {
                node.latency = u32::from(delay);
                node.latency_state = LatencyState::Success;
            }
            _ => {
                node.latency = 0;
                node.latency_state = LatencyState::Failed;
            }
        }
    }
    group.testing = false;
    true
}

pub(super) fn begin_node_delay_test(
    state: &SharedProxyState,
    group_index: usize,
    node_index: usize,
) -> Option<(String, String, String, u64, CoreState)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = bridge::lock_unpoisoned(state);
    let group = view.groups.get(group_index)?;
    let node = group.nodes.get(node_index)?;
    if node.latency_state == LatencyState::Testing {
        return None;
    }
    let (group_name, node_name, test_url) =
        (group.name.clone(), node.name.clone(), group.test_url.clone());
    let token = next_token(&mut view);
    let node = view.groups.get_mut(group_index)?.nodes.get_mut(node_index)?;
    node.latency = 0;
    node.latency_state = LatencyState::Testing;
    node.operation_token = token;
    node.result_override = true;
    Some((group_name, node_name, test_url, token, core_state))
}

pub(super) fn finish_node_delay_test(
    view: &mut ProxyViewState,
    group_name: &str,
    node_name: &str,
    token: u64,
    result: Result<u16, ApiError>,
) -> bool {
    let Some((_, group)) = view
        .groups
        .iter_mut()
        .enumerate()
        .find(|(_, g)| g.name == group_name)
    else {
        return false;
    };
    let Some(node) = group.nodes.iter_mut().find(|n| n.name == node_name) else {
        return false;
    };
    if node.operation_token != token {
        return false;
    }
    match result {
        Ok(delay) if delay > 0 => {
            node.latency = u32::from(delay);
            node.latency_state = LatencyState::Success;
        }
        Ok(_) | Err(_) => {
            node.latency = 0;
            node.latency_state = LatencyState::Failed;
        }
    }
    true
}
