use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use vague_core::routing::parser::{ParsedRuleProvider, parse_rule_yaml};

use crate::app::config;
use crate::clash::{core, ruleset};
use crate::helper::{ControlSession, IpcError};

use super::actions::reload_rules;
use super::module_mgr::retire_disconnected_network_module;
use super::proxy_ops::clear_system_proxy_platform;
use super::reconcile::reconcile_locked;
use super::recovery::close_elevated_after_unexpected_exit;
use super::session::clear_active_session;
use super::types::{
    APP_EXITING, LIFECYCLE, LIFECYCLE_WATCHER_STARTED, Lifecycle, ProxyModes, current_modes,
    lifecycle, proxy_active_signal, publish_actual_system_proxy, publish_actual_tun,
};

type ReloadPlan = (
    u64,
    crate::event::CoreRevision,
    core::ControllerSnapshot,
    Arc<ControlSession>,
);

/// 启动UI模块侧生命周期观察器；核心快照变化时维护常驻网络模块、规则重载与远程规则集刷新。
pub fn start_lifecycle(root: PathBuf) {
    LIFECYCLE.get_or_init(|| {
        tokio::sync::Mutex::new(Lifecycle {
            root,
            current: None,
            ordinary_restart_attempts: 0,
            last_applied_revision: None,
            ruleset_refresh: ruleset::RefreshTaskGroup::empty(),
            ruleset_generation: Arc::new(AtomicU64::new(0)),
            ruleset_commit_lock: Arc::new(Mutex::new(())),
            ruleset_revision: None,
        })
    });
    if LIFECYCLE_WATCHER_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    publish_actual_system_proxy(false);
    publish_actual_tun(false);

    let mut snapshots = core::subscribe_runtime_snapshot_events();
    crate::runtime::spawn_task(async move {
        process_core_snapshot().await;
        loop {
            match snapshots.recv().await {
                Ok(Some(_)) => process_core_snapshot().await,
                Ok(None) => process_core_unavailable().await,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    process_core_unavailable().await;
                    process_core_snapshot().await;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    });
}

pub(super) fn should_reload_rules_on_snapshot(
    prev_session_id: Option<u64>,
    next_session_id: Option<u64>,
    last_applied_revision: Option<crate::event::CoreRevision>,
    current_revision: crate::event::CoreRevision,
) -> bool {
    prev_session_id.is_some()
        && prev_session_id == next_session_id
        && last_applied_revision != Some(current_revision)
}

pub(super) fn stop_ruleset_refresh(lifecycle: &mut Lifecycle) {
    let _commit_guard = lifecycle
        .ruleset_commit_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    lifecycle.ruleset_refresh.shutdown();
    lifecycle.ruleset_generation.fetch_add(1, Ordering::AcqRel);
    lifecycle.ruleset_revision = None;
}

fn load_ruleset_providers(rule_yaml_path: &Path) -> Option<HashMap<String, ParsedRuleProvider>> {
    let content = match std::fs::read_to_string(rule_yaml_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            crate::log::warning(format_args!(
                "读取 rule.yaml 以启动远程规则集刷新失败（{}）：{error}",
                rule_yaml_path.display()
            ));
            return None;
        }
    };
    match parse_rule_yaml(&content) {
        Ok(parsed) if parsed.providers.is_empty() => None,
        Ok(parsed) => Some(parsed.providers),
        Err(error) => {
            crate::log::warning(format_args!("解析 rule.yaml 远程规则集配置失败：{error}"));
            None
        }
    }
}

fn refresh_ruleset_tasks(lifecycle: &mut Lifecycle, revision: crate::event::CoreRevision) {
    stop_ruleset_refresh(lifecycle);
    lifecycle.ruleset_revision = Some(revision);
    let generation = lifecycle.ruleset_generation.load(Ordering::Acquire);
    let rule_yaml_path = lifecycle.root.join("data").join("rule.yaml");
    let ruleset_dir = lifecycle.root.join("data").join("ruleset");
    let Some(providers) = load_ruleset_providers(&rule_yaml_path) else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let fetcher: Arc<dyn ruleset::RuleSetFetcher> =
        Arc::new(ruleset::HttpRuleSetFetcher::default());
    let current_generation = Arc::clone(&lifecycle.ruleset_generation);
    let commit_lock = Arc::clone(&lifecycle.ruleset_commit_lock);
    let callback_runtime = runtime.clone();
    let callback_gen_ref = Arc::clone(&current_generation);
    lifecycle.ruleset_refresh = ruleset::spawn_http_refreshes(
        ruleset::RefreshContext {
            runtime: &runtime,
            ruleset_dir: &ruleset_dir,
            fetcher: &fetcher,
            generation,
            current_generation: &current_generation,
            commit_lock: &commit_lock,
            proxy_active: proxy_active_signal().subscribe(),
        },
        &providers,
        move |names, updated_gen| {
            trigger_ruleset_reload_callback(
                &callback_runtime,
                &callback_gen_ref,
                names,
                updated_gen,
            );
        },
    );
}

pub(super) fn trigger_ruleset_reload_callback(
    runtime: &tokio::runtime::Handle,
    current_generation: &Arc<AtomicU64>,
    names: Vec<String>,
    updated_gen: u64,
) {
    if names.is_empty() || current_generation.load(Ordering::Acquire) != updated_gen {
        return;
    }
    let gen_ref = Arc::clone(current_generation);
    runtime.spawn(async move {
        if gen_ref.load(Ordering::Acquire) != updated_gen {
            return;
        }
        let joined = names.join(", ");
        if let Err(error) = reload_rules(Some(names)).await {
            crate::log::warning(format_args!(
                "批量增量重载远程规则集 [{joined}] 失败：{error}"
            ));
        }
    });
}

async fn process_core_unavailable() {
    let mut lifecycle = lifecycle().lock().await;
    if !APP_EXITING.load(Ordering::Acquire) {
        mark_core_unavailable(&mut lifecycle).await;
    }
}

fn proxy_mode_label(modes: ProxyModes) -> &'static str {
    match (modes.system, modes.tun) {
        (true, true) => "系统代理 + TUN",
        (true, false) => "系统代理",
        (false, true) => "TUN",
        (false, false) => "网络模块",
    }
}

async fn reconcile_and_plan_reload(
    lifecycle: &mut Lifecycle,
    lease: core::ControllerSnapshot,
) -> Option<ReloadPlan> {
    let modes = current_modes();
    let settings = config::get().settings;
    let current_revision = (lease.core_generation(), lease.config_version());
    let prev_session_id = lifecycle.current.as_ref().map(|current| current.id);
    match reconcile_locked(lifecycle, Some(&lease), modes, &settings.proxy, &settings.tun).await {
        Ok(warning) => {
            if let Some(warning) = warning {
                crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
            }
            let next_session_id = lifecycle.current.as_ref().map(|current| current.id);
            if (modes.system || modes.tun) && prev_session_id != next_session_id {
                crate::log::info(format_args!(
                    "代理连接成功（{}）",
                    proxy_mode_label(modes)
                ));
            }
            let reload = should_reload_rules_on_snapshot(
                prev_session_id,
                next_session_id,
                lifecycle.last_applied_revision,
                current_revision,
            );
            if !reload {
                lifecycle.last_applied_revision = Some(current_revision);
            }
            if lifecycle.ruleset_revision != Some(current_revision) {
                refresh_ruleset_tasks(lifecycle, current_revision);
            }
            let control = lifecycle
                .current
                .as_ref()
                .and_then(|current| current.control.as_ref())
                .map(|handle| Arc::clone(&handle.control));
            reload
                .then(|| next_session_id.zip(control))
                .flatten()
                .map(|(session_id, control)| (session_id, current_revision, lease, control))
        }
        Err(error) => {
            if modes.system || modes.tun {
                crate::log::error(format_args!(
                    "代理连接失败（{}）：{error}",
                    proxy_mode_label(modes)
                ));
            } else {
                crate::log::error(format_args!("代理退出失败（释放网络模块）：{error}"));
            }
            None
        }
    }
}

async fn process_core_snapshot() {
    let reload_plan = {
        let mut lifecycle = lifecycle().lock().await;
        if APP_EXITING.load(Ordering::Acquire) {
            return;
        }
        let lease = core::get_controller_snapshot().ok().flatten();
        if let Some(lease) = lease {
            reconcile_and_plan_reload(&mut lifecycle, lease).await
        } else {
            mark_core_unavailable(&mut lifecycle).await;
            None
        }
    };
    if let Some((session_id, current_revision, lease, control)) = reload_plan {
        finish_rules_reload(session_id, current_revision, lease, &control).await;
    }
}

async fn finish_rules_reload(
    session_id: u64,
    current_revision: crate::event::CoreRevision,
    lease: core::ControllerSnapshot,
    control: &ControlSession,
) {
    match control.reload_rules(None).await {
        Ok(()) => {
            let mut lifecycle = lifecycle().lock().await;
            let same_session = lifecycle
                .current
                .as_ref()
                .is_some_and(|current| current.id == session_id);
            if same_session && lease.is_current() {
                lifecycle.last_applied_revision = Some(current_revision);
            }
        }
        Err(error) => {
            crate::log::error(format_args!("配置变更后重载核心路由规则失败：{error}"));
        }
    }
}

pub(super) async fn notify_core_unavailable(
    current: &mut super::types::ManagedNetworkModule,
    error_context: &str,
) -> (bool, Option<crate::helper::ErrorCode>) {
    if APP_EXITING.load(Ordering::Acquire) {
        clear_active_session(current.id);
        current.control.take();
        return (false, None);
    }
    let Some(control) = current.control.as_ref() else {
        return (false, None);
    };
    match control.core_unavailable().await {
        Some(Ok(())) => (false, None),
        Some(Err(IpcError::PeerDisconnected)) => {
            let reported = control.reported_error();
            clear_active_session(current.id);
            current.control.take();
            (true, reported)
        }
        Some(Err(error)) => {
            crate::log::error(format_args!("{error_context}：{error}"));
            (false, None)
        }
        None => {
            clear_active_session(current.id);
            current.control.take();
            (false, None)
        }
    }
}

pub(super) async fn mark_core_unavailable(lifecycle: &mut Lifecycle) {
    stop_ruleset_refresh(lifecycle);
    lifecycle.last_applied_revision = None;

    let (session_disconnected, reported_error) = match lifecycle.current.as_mut() {
        Some(current) => notify_core_unavailable(current, "代理退出失败（通知网络模块核心暂不可用）").await,
        None => (false, None),
    };
    if session_disconnected {
        if lifecycle
            .current
            .as_ref()
            .is_some_and(|current| current.elevated)
            && current_modes().tun
        {
            close_elevated_after_unexpected_exit(lifecycle, reported_error).await;
        } else {
            retire_disconnected_network_module(lifecycle);
        }
    }
    if APP_EXITING.load(Ordering::Acquire) {
        return;
    }
    if let Err(error) = clear_system_proxy_platform().await {
        crate::log::error(format_args!("代理退出失败（清除系统代理）：{error}"));
    }
}
