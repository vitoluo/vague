use slint::{ComponentHandle, Model, ModelRc, VecModel};

use crate::{MainWindow, ProxyGroup, ProxyNode};

use super::state::{ProxyGroupState, ProxyNodeState, ProxyViewState, SharedProxyState};

fn to_slint_node(node: &ProxyNodeState) -> ProxyNode {
    ProxyNode {
        name: node.name.clone().into(),
        r#type: node.type_.clone().into(),
        latency: node.latency,
        latency_state: node.latency_state,
    }
}

pub(super) fn to_slint_group(group: &ProxyGroupState) -> ProxyGroup {
    ProxyGroup {
        name: group.name.clone().into(),
        now: group.now.clone().into(),
        open: group.open,
        testing: group.testing,
        nodes: ModelRc::new(VecModel::from(
            group.nodes.iter().map(to_slint_node).collect::<Vec<_>>(),
        )),
    }
}

pub(super) fn set_ui_model(window: &MainWindow, state: &ProxyViewState) {
    if !state.core_state.is_current() {
        return;
    }
    let model = window.global::<crate::ProxyModel>();
    let groups = state.to_slint_groups();
    let current_groups = model.get_groups();
    if let Some(groups_model) = current_groups
        .as_any()
        .downcast_ref::<VecModel<ProxyGroup>>()
    {
        sync_groups_model(groups_model, groups);
    } else {
        model.set_groups(ModelRc::new(VecModel::from(groups)));
    }
    set_ui_state(window, state);
}

pub(super) fn set_ui_state(window: &MainWindow, state: &ProxyViewState) {
    if !state.core_state.is_current() {
        return;
    }
    let model = window.global::<crate::ProxyModel>();
    model.set_loading(state.loading);
    model.set_error(state.error.clone().into());
}

pub(super) fn update_group_row(window: &MainWindow, state: &ProxyViewState, index: usize) {
    let Some(group) = state.groups.get(index) else {
        return;
    };
    let groups = window.global::<crate::ProxyModel>().get_groups();
    let Some(groups) = groups.as_any().downcast_ref::<VecModel<ProxyGroup>>() else {
        set_ui_model(window, state);
        return;
    };
    let mut next = to_slint_group(group);
    if let Some(current) = groups.row_data(index) {
        reuse_node_model(&current, &mut next);
    }
    groups.set_row_data(index, next);
    set_ui_state(window, state);
}

pub(super) fn update_node_row(
    window: &MainWindow,
    state: &ProxyViewState,
    group_index: usize,
    node_index: usize,
) {
    let Some(node) = state
        .groups
        .get(group_index)
        .and_then(|group| group.nodes.get(node_index))
    else {
        return;
    };
    let groups = window.global::<crate::ProxyModel>().get_groups();
    let Some(group) = groups.row_data(group_index) else {
        set_ui_model(window, state);
        return;
    };
    let Some(nodes) = group.nodes.as_any().downcast_ref::<VecModel<ProxyNode>>() else {
        set_ui_model(window, state);
        return;
    };
    nodes.set_row_data(node_index, to_slint_node(node));
    set_ui_state(window, state);
}

pub fn sync_ui(window: &MainWindow, state: &SharedProxyState) {
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    if !view.core_state.is_current() || view.rendered_revision == Some(view.data_revision) {
        return;
    }
    set_ui_model(window, &view);
    view.rendered_revision = Some(view.data_revision);
}

fn reuse_node_model(current: &ProxyGroup, next: &mut ProxyGroup) {
    let Some(current_nodes) = current.nodes.as_any().downcast_ref::<VecModel<ProxyNode>>() else {
        return;
    };
    let Some(next_nodes) = next.nodes.as_any().downcast_ref::<VecModel<ProxyNode>>() else {
        return;
    };
    let values = (0..next_nodes.row_count())
        .filter_map(|index| next_nodes.row_data(index))
        .collect();
    crate::controller::common::ui::sync_vec_model_in_place(current_nodes, values);
    next.nodes = current.nodes.clone();
}

pub(super) fn sync_groups_model(model: &VecModel<ProxyGroup>, groups: Vec<ProxyGroup>) {
    let target_len = groups.len();
    let common_count = model.row_count().min(target_len);
    let mut iter = groups.into_iter();
    for (index, mut group) in (0..common_count).zip(iter.by_ref()) {
        if let Some(current) = model.row_data(index) {
            reuse_node_model(&current, &mut group);
            if current.name == group.name
                && current.now == group.now
                && current.open == group.open
                && current.testing == group.testing
            {
                continue;
            }
        }
        model.set_row_data(index, group);
    }
    while model.row_count() > target_len {
        model.remove(model.row_count() - 1);
    }
    for group in iter {
        model.push(group);
    }
}
