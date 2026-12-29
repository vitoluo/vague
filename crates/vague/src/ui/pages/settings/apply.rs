// 设置页分段 diff 与异步应用编排。

use crate::config::{app_config as config, probe as probe_config, proxy_config};
use crate::service as business;

use super::effects::SettingsEffects;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AppSettingChange {
    AutoStart(bool),
    SilentStart(bool),
    Theme(config::ThemeMode),
}

impl AppSettingChange {
    pub(super) fn matches(self, app: &config::AppSettings) -> bool {
        match self {
            Self::AutoStart(enabled) => app.auto_start == enabled,
            Self::SilentStart(enabled) => app.silent_start == enabled,
            Self::Theme(mode) => app.theme == mode,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SettingsDiff {
    pub(super) probe: bool,
    pub(super) probe_select_needed: bool,
    pub(super) block_quic_proxy: bool,
    pub(super) bypass_list: bool,
    pub(super) proxy_ingress: bool,
    pub(super) tun: bool,
    pub(super) tun_runtime: bool,
    pub(super) tun_fake_ip: bool,
    pub(super) dns: bool,
    pub(super) dns_clash_reload_needed: bool,
    pub(super) geodata: bool,
}

impl SettingsDiff {
    pub(super) fn compute(
        committed: &proxy_config::ProxyConfig,
        desired: &proxy_config::ProxyConfig,
        committed_probe: &probe_config::ProbeConfig,
        desired_probe: &probe_config::ProbeConfig,
    ) -> Self {
        let tun_runtime = desired.tun.device != committed.tun.device
            || desired.tun.mtu != committed.tun.mtu
            || desired.tun.exclude_address != committed.tun.exclude_address;
        let tun_fake_ip = desired.tun.fake_ipv4_pool != committed.tun.fake_ipv4_pool
            || desired.tun.fake_ipv6_pool != committed.tun.fake_ipv6_pool;
        Self {
            probe: desired_probe != committed_probe,
            probe_select_needed: desired_probe.probe_proxy.is_some()
                && (desired_probe.probe_proxy != committed_probe.probe_proxy
                    || (desired_probe.enabled && !committed_probe.enabled)),
            block_quic_proxy: desired.proxy.block_quic_proxy != committed.proxy.block_quic_proxy,
            bypass_list: desired.proxy.bypass_list != committed.proxy.bypass_list,
            proxy_ingress: desired.proxy.allow_lan != committed.proxy.allow_lan
                || desired.proxy.bind_address != committed.proxy.bind_address
                || desired.proxy.port != committed.proxy.port,
            tun: tun_runtime || tun_fake_ip,
            tun_runtime,
            tun_fake_ip,
            dns: desired.dns != committed.dns,
            dns_clash_reload_needed: desired.dns.default_dns != committed.dns.default_dns
                || desired.dns.clash_ech_dns != committed.dns.clash_ech_dns,
            geodata: desired.geodata != committed.geodata,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        !(self.probe
            || self.block_quic_proxy
            || self.bypass_list
            || self.proxy_ingress
            || self.tun
            || self.dns
            || self.geodata)
    }

    fn needs_core_proxy_reload(&self) -> bool {
        self.block_quic_proxy || self.proxy_ingress || self.tun || self.dns
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct FailedSegments {
    pub(super) probe: bool,
    pub(super) block_quic_proxy: bool,
    pub(super) bypass_list: bool,
    pub(super) proxy_ingress: bool,
    pub(super) tun: bool,
    pub(super) dns: bool,
    pub(super) geodata: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ApplySettingsReport {
    pub(super) failed: FailedSegments,
    pub(super) errors: Vec<String>,
}

async fn persist_update<F>(label: &str, update: F) -> Result<(), String>
where
    F: FnOnce(&mut config::AppConfig) + Send + 'static,
{
    crate::ui::bridge::persist_blocking(label, move || config::try_update(update)).await
}

async fn persist_proxy_update<F>(label: &str, update: F) -> Result<(), String>
where
    F: FnOnce(&mut proxy_config::ProxyConfig) + Send + 'static,
{
    crate::ui::bridge::persist_blocking(label, move || proxy_config::try_update(update)).await
}

async fn apply_probe_segment(
    diff: &SettingsDiff,
    desired_probe: &probe_config::ProbeConfig,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let next_probe = desired_probe.clone();
    if let Err(error) = crate::ui::bridge::persist_blocking("探测设置", move || {
        probe_config::try_update(move |cfg| *cfg = next_probe)
    })
    .await
    {
        report.failed.probe = true;
        report.errors.push(error);
        return;
    }
    if diff.probe_select_needed
        && let Some(target) = desired_probe.probe_proxy.as_deref()
        && let Err(error) = effects.select_probe_proxy(target.to_string()).await
    {
        report
            .errors
            .push(format!("探测设置已保存，但切换探测代理失败：{error}"));
    }
    if let Err(error) = effects.reload_probe_config().await {
        report
            .errors
            .push(format!("探测设置已保存，但核心重载失败：{error}"));
    }
}

/// 即时保存并应用单条「应用设置」项，不依赖 Clash 或 vague-core 通信。
pub(super) async fn execute_app_setting(
    change: AppSettingChange,
    effects: &dyn SettingsEffects,
) -> Result<Option<config::ThemeMode>, String> {
    match change {
        AppSettingChange::AutoStart(enabled) => {
            effects
                .set_auto_start(enabled)
                .await
                .map_err(|error| format!("开机自启设置失败：{error}"))?;
            if let Err(error) =
                persist_update("开机自启", move |cfg| cfg.settings.app.auto_start = enabled).await
            {
                if let Err(rollback_error) = effects.set_auto_start(!enabled).await {
                    crate::log::warning(format_args!(
                        "回滚开机自启系统设置失败：{rollback_error}"
                    ));
                }
                return Err(error);
            }
            Ok(None)
        }
        AppSettingChange::SilentStart(enabled) => {
            persist_update("静默启动", move |cfg| cfg.settings.app.silent_start = enabled).await?;
            Ok(None)
        }
        AppSettingChange::Theme(mode) => {
            persist_update("主题", move |cfg| cfg.settings.app.theme = mode).await?;
            Ok(Some(mode))
        }
    }
}

#[derive(Default)]
struct PersistedSegments {
    block_quic_proxy: bool,
    proxy_ingress: bool,
    tun: bool,
    dns: bool,
    geodata: bool,
}

impl PersistedSegments {
    fn needs_core_proxy_reload(&self) -> bool {
        self.block_quic_proxy || self.proxy_ingress || self.tun || self.dns
    }
}

async fn persist_proxy_config_segments(
    diff: &SettingsDiff,
    desired: &proxy_config::ProxyConfig,
    report: &mut ApplySettingsReport,
) -> PersistedSegments {
    let mut persisted = PersistedSegments::default();
    if diff.block_quic_proxy {
        let enabled = desired.proxy.block_quic_proxy;
        if let Err(error) =
            persist_proxy_update("QUIC 拦截", move |cfg| cfg.proxy.block_quic_proxy = enabled).await
        {
            report.failed.block_quic_proxy = true;
            report.errors.push(format!("保存 QUIC 代理拦截设置失败：{error}"));
        } else {
            persisted.block_quic_proxy = true;
        }
    }
    if diff.proxy_ingress {
        let (allow_lan, bind_address, port) = (
            desired.proxy.allow_lan,
            desired.proxy.bind_address.clone(),
            desired.proxy.port,
        );
        if let Err(error) = persist_proxy_update("代理监听设置", move |cfg| {
            cfg.proxy.allow_lan = allow_lan;
            cfg.proxy.bind_address = bind_address;
            cfg.proxy.port = port;
        })
        .await
        {
            report.failed.proxy_ingress = true;
            report.errors.push(error);
        } else {
            persisted.proxy_ingress = true;
        }
    }
    if diff.tun {
        let next_tun = desired.tun.clone();
        if let Err(error) = persist_proxy_update("TUN 设置", move |cfg| cfg.tun = next_tun).await {
            report.failed.tun = true;
            report.errors.push(error);
        } else {
            persisted.tun = true;
        }
    }
    if diff.dns {
        let next_dns = desired.dns.clone();
        if let Err(error) = persist_proxy_update("DNS 设置", move |cfg| cfg.dns = next_dns).await {
            report.failed.dns = true;
            report.errors.push(error);
        } else {
            persisted.dns = true;
        }
    }
    persisted
}

async fn rollback_proxy_config_segments(
    before: &proxy_config::ProxyConfig,
    persisted: &PersistedSegments,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let before_clone = before.clone();
    let (bq, pi, tun, dns) = (
        persisted.block_quic_proxy,
        persisted.proxy_ingress,
        persisted.tun,
        persisted.dns,
    );
    if let Err(error) = persist_proxy_update("回滚代理配置", move |cfg| {
        if bq {
            cfg.proxy.block_quic_proxy = before_clone.proxy.block_quic_proxy;
        }
        if pi {
            cfg.proxy.allow_lan = before_clone.proxy.allow_lan;
            cfg.proxy.bind_address = before_clone.proxy.bind_address;
            cfg.proxy.port = before_clone.proxy.port;
        }
        if tun {
            cfg.tun = before_clone.tun;
        }
        if dns {
            cfg.dns = before_clone.dns;
        }
    })
    .await
    {
        crate::log::warning(format_args!("代理配置重载失败后回滚磁盘配置失败：{error}"));
    } else if let Err(reload_err) = effects.reload_proxy_config().await {
        crate::log::warning(format_args!(
            "代理配置回滚后重新通知核心重载失败：{reload_err}"
        ));
    }
    report.failed.block_quic_proxy |= bq;
    report.failed.proxy_ingress |= pi;
    report.failed.tun |= tun;
    report.failed.dns |= dns;
}

pub(super) async fn execute_apply_plan(
    diff: SettingsDiff,
    desired: proxy_config::ProxyConfig,
    desired_probe: probe_config::ProbeConfig,
    effects: &dyn SettingsEffects,
) -> ApplySettingsReport {
    let mut report = ApplySettingsReport::default();
    if diff.probe {
        apply_probe_segment(&diff, &desired_probe, effects, &mut report).await;
    }
    if diff.bypass_list {
        let values = desired.proxy.bypass_list.clone();
        let persist_values = values.clone();
        if let Err(error) =
            persist_proxy_update("跳过代理", move |cfg| cfg.proxy.bypass_list = persist_values)
                .await
        {
            report.failed.bypass_list = true;
            report.errors.push(error);
        } else if let Err(error) = effects.set_proxy_bypass(values).await {
            report
                .errors
                .push(format!("跳过代理已保存，但平台刷新失败：{error}"));
        }
    }
    let mut persisted_geodata = false;
    if diff.geodata {
        let next_geodata = desired.geodata.clone();
        let notify_geodata = next_geodata.clone();
        if let Err(error) =
            persist_proxy_update("GeoData 设置", move |cfg| cfg.geodata = next_geodata).await
        {
            report.failed.geodata = true;
            report.errors.push(error);
        } else {
            persisted_geodata = true;
            effects.refresh_geodata(notify_geodata);
        }
    }
    if diff.needs_core_proxy_reload() {
        let before = proxy_config::get();
        let mut persisted = persist_proxy_config_segments(&diff, &desired, &mut report).await;
        persisted.geodata = persisted_geodata;
        if persisted.needs_core_proxy_reload() {
            match effects.reload_proxy_config().await {
                Ok(()) => {
                    if persisted.proxy_ingress
                        && let Err(error) = effects.refresh_system_proxy(desired.proxy.clone()).await
                    {
                        report
                            .errors
                            .push(format!("代理设置已生效，但刷新系统代理失败：{error}"));
                    }
                }
                Err(error) => {
                    let message = business::format_proxy_reload_error(error, desired.proxy.port);
                    rollback_proxy_config_segments(&before, &persisted, effects, &mut report).await;
                    report.errors.push(message);
                }
            }
        }
    }
    if diff.dns_clash_reload_needed
        && !report.failed.dns
        && let Err(error) = effects.reload_clash_config().await
    {
        report
            .errors
            .push(format!("DNS 设置已保存，但 Clash 配置重载失败：{error}"));
    }
    report
}
