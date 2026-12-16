use std::collections::HashMap;

use slint::Weak;

use crate::MainWindow;
use crate::clash::api::{self, ApiError};
use crate::consts::TEST_TIMEOUT_MS;
use crate::event::CoreState;

use super::state::{
    LATENCY_FAILED, LATENCY_SUCCESS, LATENCY_TESTING, ProxyViewState, SharedProxyState, next_token,
};
use super::ui_sync::{update_group_row, update_node_row};

fn begin_group_delay_test(
    weak: &Weak<MainWindow>,
    state: &SharedProxyState,
    group_index: i32,
) -> Option<(String, String, u64, CoreState)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    let index = group_index.max(0) as usize;
    if view.groups.get(index)?.testing {
        return None;
    }
    let token = next_token(&mut view);
    let group = view.groups.get_mut(index)?;
    group.testing = true;
    group.test_token = token;
    for node in &mut group.nodes {
        node.latency = 0;
        node.latency_state = LATENCY_TESTING;
        node.operation_token = token;
        node.result_override = true;
    }
    let (group_name, test_url) = (group.name.clone(), group.test_url.clone());
    view.mark_dirty();
    if let Some(window) = weak.upgrade() {
        update_group_row(&window, &view, index);
        view.rendered_revision = Some(view.data_revision);
    }
    Some((group_name, test_url, token, core_state))
}

fn finish_group_delay_test(
    window: &MainWindow,
    view: &mut ProxyViewState,
    group_name: &str,
    token: u64,
    result: Result<HashMap<String, u16>, ApiError>,
) {
    let Some(group) = view.groups.iter_mut().find(|g| g.name == group_name) else {
        return;
    };
    if group.test_token != token {
        return;
    }
    for node in &mut group.nodes {
        if node.operation_token != token {
            continue;
        }
        match result.as_ref().ok().and_then(|d| d.get(&node.name).copied()) {
            Some(delay) if delay > 0 => {
                node.latency = delay as i32;
                node.latency_state = LATENCY_SUCCESS;
            }
            _ => {
                node.latency = 0;
                node.latency_state = LATENCY_FAILED;
            }
        }
    }
    group.testing = false;
    view.mark_dirty();
    if let Some(index) = view.groups.iter().position(|g| g.name == group_name) {
        update_group_row(window, view, index);
        view.rendered_revision = Some(view.data_revision);
    }
}

pub fn test_group_async(weak: Weak<MainWindow>, state: SharedProxyState, group_index: i32) {
    let Some((group_name, test_url, token, core_state)) =
        begin_group_delay_test(&weak, &state, group_index)
    else {
        return;
    };
    crate::runtime::spawn_task(async move {
        let result = api::get_group_delay(&group_name, &test_url, TEST_TIMEOUT_MS).await;
        if let Err(error) = &result {
            crate::log::error(format_args!("代理组延迟测试失败，组={group_name}：{error}"));
        }
        crate::controller::common::ui::invoke_ui(&weak, "代理页 UI 回调失败", move |window| {
            if !core_state.is_current() {
                return;
            }
            let mut view = crate::controller::common::ui::lock_unpoisoned(&state);
            finish_group_delay_test(&window, &mut view, &group_name, token, result);
        });
    });
}

fn begin_node_delay_test(
    weak: &Weak<MainWindow>,
    state: &SharedProxyState,
    group_index: i32,
    node_index: i32,
) -> Option<(String, String, String, u64, CoreState)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    let (group_pos, node_pos) = (group_index.max(0) as usize, node_index.max(0) as usize);
    let group = view.groups.get(group_pos)?;
    let node = group.nodes.get(node_pos)?;
    if node.latency_state == LATENCY_TESTING {
        return None;
    }
    let (group_name, node_name, test_url) =
        (group.name.clone(), node.name.clone(), group.test_url.clone());
    let token = next_token(&mut view);
    let node = view.groups.get_mut(group_pos)?.nodes.get_mut(node_pos)?;
    node.latency = 0;
    node.latency_state = LATENCY_TESTING;
    node.operation_token = token;
    node.result_override = true;
    view.mark_dirty();
    if let Some(window) = weak.upgrade() {
        update_node_row(&window, &view, group_pos, node_pos);
        view.rendered_revision = Some(view.data_revision);
    }
    Some((group_name, node_name, test_url, token, core_state))
}

fn finish_node_delay_test(
    window: &MainWindow,
    view: &mut ProxyViewState,
    group_name: &str,
    node_name: &str,
    token: u64,
    result: Result<u16, ApiError>,
) {
    let Some(group) = view.groups.iter_mut().find(|g| g.name == group_name) else {
        return;
    };
    let Some(node) = group.nodes.iter_mut().find(|n| n.name == node_name) else {
        return;
    };
    if node.operation_token != token {
        return;
    }
    match result {
        Ok(delay) if delay > 0 => {
            node.latency = delay as i32;
            node.latency_state = LATENCY_SUCCESS;
        }
        Ok(_) | Err(_) => {
            node.latency = 0;
            node.latency_state = LATENCY_FAILED;
        }
    }
    view.mark_dirty();
    if let Some(gi) = view.groups.iter().position(|g| g.name == group_name)
        && let Some(ni) = view.groups[gi].nodes.iter().position(|n| n.name == node_name)
    {
        update_node_row(window, view, gi, ni);
        view.rendered_revision = Some(view.data_revision);
    }
}

pub fn test_node_async(
    weak: Weak<MainWindow>,
    state: SharedProxyState,
    group_index: i32,
    node_index: i32,
) {
    let Some((group_name, node_name, test_url, token, core_state)) =
        begin_node_delay_test(&weak, &state, group_index, node_index)
    else {
        return;
    };
    crate::runtime::spawn_task(async move {
        let result = api::get_proxy_delay(&node_name, &test_url, TEST_TIMEOUT_MS).await;
        if let Err(error) = &result {
            crate::log::error(format_args!(
                "代理节点延迟测试失败，组={group_name}，节点={node_name}：{error}"
            ));
        }
        crate::controller::common::ui::invoke_ui(&weak, "代理页 UI 回调失败", move |window| {
            if !core_state.is_current() {
                return;
            }
            let mut view = crate::controller::common::ui::lock_unpoisoned(&state);
            finish_node_delay_test(&window, &mut view, &group_name, &node_name, token, result);
        });
    });
}
