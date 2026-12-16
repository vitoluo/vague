use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};

use super::detector::ProbeTarget;
use crate::outbound::SsOutbound;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct TempRouteSnapshot {
    probe_group: Option<String>,
    targets: HashSet<ProbeTarget>,
}

/// 临时探测路由表：维护内存活跃探测目标集合与当前专属代理策略组映射。
pub struct TempProbeRouteTable {
    snapshot: ArcSwap<TempRouteSnapshot>,
    write_lock: Mutex<()>,
    ss_outbound: ArcSwapOption<ArcSwapOption<SsOutbound>>,
}

impl Default for TempProbeRouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TempProbeRouteTable {
    /// 创建空临时探测路由表。
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(TempRouteSnapshot::default()),
            write_lock: Mutex::new(()),
            ss_outbound: ArcSwapOption::empty(),
        }
    }

    /// 绑定核心管线的 SS 出站原子句柄，用于在组名切换过渡窗口内校验凭据就绪状态。
    pub fn attach_ss_outbound(&self, ss: Arc<ArcSwapOption<SsOutbound>>) {
        self.ss_outbound.store(Some(ss));
    }

    /// 更新当前专属 probe 策略组名；组名变更返回 `true`，置为 `None` 时同步清空目标集合。
    pub fn set_probe_group(&self, group: Option<String>) -> bool {
        let normalized = group
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.snapshot.load();
        if current.probe_group == normalized {
            return false;
        }
        let targets = if normalized.is_some() {
            current.targets.clone()
        } else {
            HashSet::new()
        };
        self.snapshot.store(Arc::new(TempRouteSnapshot {
            probe_group: normalized,
            targets,
        }));
        true
    }

    /// 获取当前配置的专属 probe 策略组名。
    pub fn probe_group(&self) -> Option<String> {
        self.snapshot.load().probe_group.clone()
    }

    /// 插入临时代理路由目标；已存在或当前无专属策略组时返回 `false`。
    pub fn insert(&self, target: ProbeTarget) -> bool {
        let Some(target) = normalize_target(target) else {
            return false;
        };
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.snapshot.load();
        if current.probe_group.is_none() || current.targets.contains(&target) {
            return false;
        }
        let mut next = (**current).clone();
        next.targets.insert(target);
        self.snapshot.store(Arc::new(next));
        true
    }

    /// 移除指定临时代理路由目标；目标存在时返回 `true`。
    pub fn remove(&self, target: &ProbeTarget) -> bool {
        let Some(target) = normalize_target(target.clone()) else {
            return false;
        };
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.snapshot.load();
        if !current.targets.contains(&target) {
            return false;
        }
        let mut next = (**current).clone();
        next.targets.remove(&target);
        self.snapshot.store(Arc::new(next));
        true
    }

    /// 按条件保留临时代理路由目标。
    pub fn retain(&self, pred: impl Fn(&ProbeTarget) -> bool) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.snapshot.load();
        if current.targets.is_empty() {
            return;
        }
        let mut next = (**current).clone();
        let before = next.targets.len();
        next.targets.retain(|target| pred(target));
        if next.targets.len() != before {
            self.snapshot.store(Arc::new(next));
        }
    }

    /// 清空全部临时代理路由目标（保留当前策略组名）。
    pub fn clear(&self) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.snapshot.load();
        if current.targets.is_empty() {
            return;
        }
        self.snapshot.store(Arc::new(TempRouteSnapshot {
            probe_group: current.probe_group.clone(),
            targets: HashSet::new(),
        }));
    }

    /// 判断目标当前是否位于临时代理路由表中。
    pub fn contains(&self, target: &ProbeTarget) -> bool {
        normalize_target(target.clone())
            .is_some_and(|norm| self.snapshot.load().targets.contains(&norm))
    }

    /// 无锁匹配入站请求的域名或目标 IP；若已绑定 SS 出站则校验组名凭据已就绪。
    pub fn match_request(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
    ) -> Option<(ProbeTarget, String)> {
        let snap = self.snapshot.load();
        let group = snap.probe_group.as_ref().filter(|name| !name.is_empty())?;
        if !self.is_group_usable(group) {
            return None;
        }
        let candidate = candidate_target(domain, dst_ip)?;
        snap.targets
            .get(&candidate)
            .map(|matched| (matched.clone(), group.clone()))
    }

    fn is_group_usable(&self, group: &str) -> bool {
        let Some(holder) = self.ss_outbound.load_full() else {
            return true;
        };
        let Some(ss) = holder.load_full() else {
            return false;
        };
        !ss.is_stopped() && ss.config().user_psks().contains_key(group)
    }
}

fn candidate_target(domain: Option<&str>, dst_ip: Option<IpAddr>) -> Option<ProbeTarget> {
    if let Some(raw_domain) = domain {
        let trimmed = raw_domain.trim();
        if !trimmed.is_empty() {
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Some(ProbeTarget::Ip(ip.to_canonical()));
            }
            let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
            return (!norm.is_empty()).then_some(ProbeTarget::Domain(norm));
        }
    }
    dst_ip.map(|ip| ProbeTarget::Ip(ip.to_canonical()))
}

fn normalize_target(target: ProbeTarget) -> Option<ProbeTarget> {
    match target {
        ProbeTarget::Domain(domain) => {
            let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            (!norm.is_empty()).then_some(ProbeTarget::Domain(norm))
        }
        ProbeTarget::Ip(ip) => Some(ProbeTarget::Ip(ip.to_canonical())),
    }
}

#[cfg(test)]
#[path = "route_test.rs"]
mod tests;
