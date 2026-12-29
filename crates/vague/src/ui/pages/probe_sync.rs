// 无视图依赖的跨页探测同步接缝：解耦代理页/配置页与设置页视图。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::clash::api::ProxyEntry;
use crate::ui::bridge;

/// 探测代理候选项。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeTarget {
    pub(crate) name: String,
    pub(crate) label: String,
}

/// 从探测策略组 `probe_group_name` 的成员中筛选可用于探测出站的节点与策略组，对齐旧版 Slint 逻辑。
pub(crate) fn build_probe_targets(
    proxies: &HashMap<String, ProxyEntry>,
    probe_group_name: Option<&str>,
) -> Vec<ProbeTarget> {
    let Some(group_name) = probe_group_name.filter(|name| !name.trim().is_empty()) else {
        return Vec::new();
    };
    let Some(group) = proxies.get(group_name) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut targets = group
        .all
        .iter()
        .filter_map(|member| {
            if member == group_name
                || member.eq_ignore_ascii_case("GLOBAL")
                || member.eq_ignore_ascii_case("DIRECT")
                || member.eq_ignore_ascii_case("REJECT")
                || !seen.insert(member.as_str())
            {
                return None;
            }
            let entry = proxies.get(member)?;
            if matches!(
                entry.type_.to_ascii_lowercase().as_str(),
                "direct" | "reject"
            ) {
                return None;
            }
            let kind = if entry.all.is_empty() {
                "节点"
            } else {
                "策略组"
            };
            Some(ProbeTarget {
                name: entry.name.clone(),
                label: format!("{kind} · {}", entry.name),
            })
        })
        .collect::<Vec<_>>();
    targets.sort_by(|left, right| left.label.cmp(&right.label));
    targets
}

/// 跨页探测同步事件。
#[derive(Clone, Debug)]
pub(crate) enum ProbeSyncEvent {
    ProxySelected(String),
    ProbeDisabled { removed_target: Option<String> },
}

pub(crate) type ProbeSyncHandler = Arc<dyn Fn(ProbeSyncEvent) + Send + Sync>;

/// 共享的探测同步接收槽，由设置页在挂载后注册处理器。
#[derive(Clone, Default)]
pub(crate) struct ProbeSyncSink {
    handler: Arc<Mutex<Option<ProbeSyncHandler>>>,
}

impl ProbeSyncSink {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set_handler(&self, handler: ProbeSyncHandler) {
        *bridge::lock_unpoisoned(&self.handler) = Some(handler);
    }

    pub(crate) fn emit(&self, event: ProbeSyncEvent) {
        let handler = bridge::lock_unpoisoned(&self.handler).clone();
        if let Some(handler) = handler {
            handler(event);
        }
    }
}
