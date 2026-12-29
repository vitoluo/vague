// 托管 GeoData 后台常驻更新管理器：独立于 Clash 核心生命周期运行，仅在应用退出时停止。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::sync::watch;
use vague_rule::proxy_config::GeoDataConfig;

use crate::clash::ruleset::{
    self, HttpRuleSetFetcher, ManagedRefreshContext, ManagedResource, RefreshPolicy,
    RefreshTaskGroup, RuleSetFetcher,
};
use crate::config::proxy_config;
use crate::consts::GEODATA_DIR;

use super::actions::reload_geodata;
use super::types::{business_runtime, is_app_exiting, proxy_active_signal};

const GEODATA_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const SECS_PER_DAY: u64 = 86_400;

const WIRE_TYPE_VARINT: u8 = 0;
const WIRE_TYPE_FIXED64: u8 = 1;
const WIRE_TYPE_BYTES: u8 = 2;
const WIRE_TYPE_FIXED32: u8 = 5;

/// 最小 protobuf wire 结构校验：非空、varint 合法、字段号非 0、wire_type 合法且长度不越界。
pub(super) fn validate_protobuf_wire(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        bail!("GeoData 响应内容为空");
    }
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let raw_tag = read_varint(bytes, &mut pos)?;
        let wire_type = (raw_tag & 0x07) as u8;
        let field = u32::try_from(raw_tag >> 3).map_err(|_| anyhow::anyhow!("protobuf 字段号溢出"))?;
        if field == 0 {
            bail!("protobuf 字段号不能为 0");
        }
        match wire_type {
            WIRE_TYPE_VARINT => {
                let _ = read_varint(bytes, &mut pos)?;
            }
            WIRE_TYPE_FIXED64 => skip_bytes(bytes, &mut pos, 8)?,
            WIRE_TYPE_BYTES => {
                let len = usize::try_from(read_varint(bytes, &mut pos)?)
                    .map_err(|_| anyhow::anyhow!("protobuf 长度溢出"))?;
                skip_bytes(bytes, &mut pos, len)?;
            }
            WIRE_TYPE_FIXED32 => skip_bytes(bytes, &mut pos, 4)?,
            other => bail!("不支持的 protobuf wire_type：{other}"),
        }
    }
    Ok(())
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for index in 0..10 {
        let Some(&byte) = buf.get(*pos) else {
            bail!("protobuf varint 意外截断");
        };
        if index == 9 && byte > 1 {
            bail!("protobuf varint 第 10 字节溢出");
        }
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    bail!("protobuf varint 超过 10 字节限制")
}

fn skip_bytes(buf: &[u8], pos: &mut usize, len: usize) -> Result<()> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("protobuf 字节偏移溢出"))?;
    if end > buf.len() {
        bail!("protobuf 字段长度越界");
    }
    *pos = end;
    Ok(())
}

pub(super) struct GeoDataManager {
    root: PathBuf,
    current_cfg: GeoDataConfig,
    refresh: RefreshTaskGroup,
    generation: Arc<AtomicU64>,
    commit_lock: Arc<Mutex<()>>,
    fetcher: Arc<dyn RuleSetFetcher>,
    policy: RefreshPolicy,
}

impl GeoDataManager {
    fn new(
        root: PathBuf,
        initial_cfg: GeoDataConfig,
        fetcher: Arc<dyn RuleSetFetcher>,
        policy: RefreshPolicy,
    ) -> Self {
        Self {
            root,
            current_cfg: initial_cfg,
            refresh: RefreshTaskGroup::empty(),
            generation: Arc::new(AtomicU64::new(0)),
            commit_lock: Arc::new(Mutex::new(())),
            fetcher,
            policy,
        }
    }

    fn stop_tasks(&mut self) {
        let _commit_guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh.shutdown();
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    fn build_resources(
        &self,
        cfg: &GeoDataConfig,
        force_geoip: bool,
        force_geosite: bool,
    ) -> Vec<ManagedResource> {
        let geodata_dir = self.root.join(GEODATA_DIR);
        let interval_secs = u64::from(cfg.update_interval_days).saturating_mul(SECS_PER_DAY);
        let validator: ruleset::ResourceValidator = Arc::new(validate_protobuf_wire);
        vec![
            ManagedResource {
                name: "geoip.dat".to_owned(),
                label: "GeoData".to_owned(),
                url: cfg.geoip_url.clone(),
                target_path: geodata_dir.join("geoip.dat"),
                interval_secs,
                force_now: force_geoip,
                validator: Arc::clone(&validator),
            },
            ManagedResource {
                name: "geosite.dat".to_owned(),
                label: "GeoData".to_owned(),
                url: cfg.geosite_url.clone(),
                target_path: geodata_dir.join("geosite.dat"),
                interval_secs,
                force_now: force_geosite,
                validator,
            },
        ]
    }

    fn start_tasks(
        &mut self,
        runtime: &tokio::runtime::Handle,
        proxy_active: watch::Receiver<bool>,
        force_geoip: bool,
        force_geosite: bool,
        on_updated: impl Fn(Vec<String>, u64) + Send + Sync + 'static,
    ) {
        self.stop_tasks();
        let generation = self.generation.load(Ordering::Acquire);
        let resources = self.build_resources(&self.current_cfg, force_geoip, force_geosite);
        self.refresh = ruleset::spawn_managed_refreshes_with_policy(
            ManagedRefreshContext {
                runtime,
                fetcher: &self.fetcher,
                generation,
                current_generation: &self.generation,
                commit_lock: &self.commit_lock,
                proxy_active,
            },
            resources,
            self.policy,
            on_updated,
        );
    }

    fn apply_config(
        &mut self,
        runtime: &tokio::runtime::Handle,
        proxy_active: watch::Receiver<bool>,
        next: GeoDataConfig,
        exiting: bool,
        on_updated: impl Fn(Vec<String>, u64) + Send + Sync + 'static,
    ) -> bool {
        if exiting || self.current_cfg == next {
            return false;
        }
        let force_geoip = next.geoip_url != self.current_cfg.geoip_url;
        let force_geosite = next.geosite_url != self.current_cfg.geosite_url;
        self.current_cfg = next;
        self.start_tasks(runtime, proxy_active, force_geoip, force_geosite, on_updated);
        true
    }
}

fn default_reload_callback(
    runtime: tokio::runtime::Handle,
    current_generation: Arc<AtomicU64>,
) -> impl Fn(Vec<String>, u64) + Send + Sync + 'static {
    move |names, updated_gen| {
        if names.is_empty() || current_generation.load(Ordering::Acquire) != updated_gen {
            return;
        }
        let gen_ref = Arc::clone(&current_generation);
        runtime.spawn(async move {
            if is_app_exiting() || gen_ref.load(Ordering::Acquire) != updated_gen {
                return;
            }
            let joined = names.join(", ");
            if let Err(error) = reload_geodata().await {
                crate::log::warning(format_args!(
                    "推送 GeoData [{joined}] 重载通知失败：{error}"
                ));
            }
        });
    }
}

/// 随应用生命周期常驻启动 GeoData 更新任务（不依赖 Clash 核心状态或调用方 Tokio 上下文）。
pub(super) fn start_geodata_refresh(root: PathBuf) {
    if is_app_exiting() {
        return;
    }
    let runtime = crate::runtime::handle();
    let rt = business_runtime();
    let mut already_exists = true;
    let slot = rt.geodata_refresh.get_or_init(|| {
        already_exists = false;
        let initial_cfg = proxy_config::try_get().map_or_else(GeoDataConfig::default, |c| c.geodata);
        let fetcher: Arc<dyn RuleSetFetcher> =
            Arc::new(HttpRuleSetFetcher::new(GEODATA_FETCH_TIMEOUT));
        Mutex::new(GeoDataManager::new(
            root,
            initial_cfg,
            fetcher,
            RefreshPolicy::default(),
        ))
    });
    if already_exists {
        return;
    }
    let mut manager = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if is_app_exiting() {
        return;
    }
    let cb = default_reload_callback(runtime.clone(), Arc::clone(&manager.generation));
    manager.start_tasks(&runtime, proxy_active_signal().subscribe(), false, false, cb);
}

/// 通知常驻 GeoData 更新任务应用新配置：URL 变更立即强制重下该文件，仅天数变更按 mtime 重算延迟。
pub(crate) fn notify_geodata_config_changed(next: GeoDataConfig) {
    if is_app_exiting() {
        return;
    }
    let Some(slot) = business_runtime().geodata_refresh.get() else {
        return;
    };
    let runtime = crate::runtime::handle();
    let mut manager = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if is_app_exiting() {
        return;
    }
    let cb = default_reload_callback(runtime.clone(), Arc::clone(&manager.generation));
    manager.apply_config(&runtime, proxy_active_signal().subscribe(), next, false, cb);
}

/// 仅在应用退出路径停止常驻 GeoData 更新任务。
pub(super) fn stop_geodata_refresh() {
    if let Some(slot) = business_runtime().geodata_refresh.get() {
        let mut manager = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        manager.stop_tasks();
    }
}

#[cfg(test)]
#[path = "geodata_test.rs"]
mod tests;
