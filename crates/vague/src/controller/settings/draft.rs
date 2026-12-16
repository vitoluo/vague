// 设置页两阶段草稿模型、全量解析校验与脏状态计算。

use crate::app::{config, probe_config};

use super::SettingsViewState;
use super::apply::FailedSegments;
use super::validation::{
    is_valid_bind_address, parse_probe_value, parse_proxy_port, parse_tun_mtu,
    tun_device_or_default, validate_list, validate_tun_settings,
};

/// 文本输入框的原始字符串草稿，用于承载尚未合法的半成品编辑。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TextDraft {
    pub tun_device: String,
    pub tun_mtu: String,
    pub bind_address: String,
    pub proxy_port: String,
    pub probe_connect_timeout_seconds: String,
    pub probe_window_seconds: String,
    pub probe_direct_kb_per_second: String,
    pub probe_proxy_kb_per_second: String,
}

impl TextDraft {
    pub(super) fn from_settings(
        settings: &config::Settings,
        probe: &probe_config::ProbeConfig,
    ) -> Self {
        Self {
            tun_device: settings.tun.device.clone(),
            tun_mtu: settings.tun.mtu.to_string(),
            bind_address: settings.proxy.bind_address.clone(),
            proxy_port: settings.proxy.port.to_string(),
            probe_connect_timeout_seconds: probe.connect_timeout_seconds.to_string(),
            probe_window_seconds: probe.low_speed.window_seconds.to_string(),
            probe_direct_kb_per_second: probe.low_speed.direct_kb_per_second.to_string(),
            probe_proxy_kb_per_second: probe.low_speed.proxy_kb_per_second.to_string(),
        }
    }
}

impl SettingsViewState {
    /// 以当前已落盘配置初始化全部临时草稿。
    pub(super) fn load_draft_from(
        &mut self,
        committed: &config::Settings,
        committed_probe: &probe_config::ProbeConfig,
    ) {
        self.draft = committed.clone();
        self.probe_draft = committed_probe.clone();
        self.text_draft = TextDraft::from_settings(committed, committed_probe);
        self.settings_dirty = self.core_apply_pending;
    }

    fn resolve_probe_draft(
        &self,
        committed_probe: &probe_config::ProbeConfig,
    ) -> Result<probe_config::ProbeConfig, String> {
        let mut probe = self.probe_draft.clone();
        probe.connect_timeout_seconds =
            parse_probe_value(&self.text_draft.probe_connect_timeout_seconds)
                .ok_or_else(|| "连接超时必须为 1 到 10 的整数".to_string())?;
        if probe.low_speed.enabled {
            probe.low_speed.window_seconds =
                parse_probe_value(&self.text_draft.probe_window_seconds)
                    .ok_or_else(|| "观察时长必须为非负整数".to_string())?;
            probe.low_speed.direct_kb_per_second =
                parse_probe_value(&self.text_draft.probe_direct_kb_per_second)
                    .ok_or_else(|| "网速阈值必须为非负整数".to_string())?;
            probe.low_speed.proxy_kb_per_second =
                parse_probe_value(&self.text_draft.probe_proxy_kb_per_second)
                    .ok_or_else(|| "网速阈值必须为非负整数".to_string())?;
        } else {
            // 隐藏态下对未生效的低速文本草稿按窗口与速率对粒度回退，避免阻塞其他设置应用。
            probe.low_speed.window_seconds =
                parse_probe_value(&self.text_draft.probe_window_seconds)
                    .filter(|value| *value >= 3)
                    .unwrap_or(committed_probe.low_speed.window_seconds);
            let (direct, proxy) = parse_probe_value(&self.text_draft.probe_direct_kb_per_second)
                .zip(parse_probe_value(
                    &self.text_draft.probe_proxy_kb_per_second,
                ))
                .filter(|(direct, proxy)| *direct >= 1 && *proxy > *direct)
                .unwrap_or((
                    committed_probe.low_speed.direct_kb_per_second,
                    committed_probe.low_speed.proxy_kb_per_second,
                ));
            probe.low_speed.direct_kb_per_second = direct;
            probe.low_speed.proxy_kb_per_second = proxy;
        }
        probe_config::normalize(&mut probe);
        probe_config::validate_limits(&probe)?;
        Ok(probe)
    }

    /// 校验并将当前临时草稿解析为结构化 Settings 与 ProbeConfig。
    pub(super) fn resolve_draft_settings(
        &self,
        committed_probe: &probe_config::ProbeConfig,
    ) -> Result<(config::Settings, probe_config::ProbeConfig), String> {
        let mut resolved = self.draft.clone();
        let bind_address = self.text_draft.bind_address.trim();
        if !is_valid_bind_address(bind_address) {
            return Err("监听地址必须是 * 或有效的 IPv4、IPv6 地址".to_string());
        }
        resolved.proxy.bind_address = bind_address.to_string();
        resolved.proxy.port = parse_proxy_port(&self.text_draft.proxy_port)?;
        validate_list(2, &resolved.proxy.bypass_list)?;

        resolved.tun.device = tun_device_or_default(&self.text_draft.tun_device);
        resolved.tun.mtu = parse_tun_mtu(&self.text_draft.tun_mtu)?;
        validate_tun_settings(&resolved.tun)?;

        let resolved_probe = self.resolve_probe_draft(committed_probe)?;
        Ok((resolved, resolved_probe))
    }

    /// 按归一化草稿对比当前实机已落盘配置，刷新并返回是否需要显示「应用设置」。
    pub(super) fn recompute_dirty(
        &mut self,
        committed: &config::Settings,
        committed_probe: &probe_config::ProbeConfig,
    ) -> bool {
        let dirty = self.core_apply_pending
            || match self.resolve_draft_settings(committed_probe) {
                Ok((resolved, resolved_probe)) => {
                    resolved != *committed || resolved_probe != *committed_probe
                }
                Err(_) => true,
            };
        self.settings_dirty = dirty;
        dirty
    }

    /// 提交前置全量校验（包含启用探测时的目标可用性检查）。
    pub(super) fn validate_for_apply(
        &self,
        _committed: &config::Settings,
        committed_probe: &probe_config::ProbeConfig,
        current_revision: crate::event::CoreRevision,
    ) -> Result<(config::Settings, probe_config::ProbeConfig), String> {
        let (resolved, resolved_probe) = self.resolve_draft_settings(committed_probe)?;
        validate_probe_target_on_apply(self, &resolved_probe, committed_probe, current_revision)?;
        Ok((resolved, resolved_probe))
    }

    /// 提交结束后，仅将未失败段同步为最新已落盘值，保留失败段草稿便于用户重试。
    pub(super) fn sync_committed_segments(
        &mut self,
        committed: &config::Settings,
        committed_probe: &probe_config::ProbeConfig,
        failed: &FailedSegments,
    ) {
        sync_app_and_clash_segments(self, committed, failed);
        sync_proxy_segments(self, committed, failed);
        sync_tun_and_probe_segments(self, committed, committed_probe, failed);
        self.recompute_dirty(committed, committed_probe);
    }
}

fn validate_probe_target_on_apply(
    view: &SettingsViewState,
    resolved_probe: &probe_config::ProbeConfig,
    committed_probe: &probe_config::ProbeConfig,
    current_revision: crate::event::CoreRevision,
) -> Result<(), String> {
    if resolved_probe == committed_probe {
        return Ok(());
    }
    if resolved_probe.enabled && resolved_probe.probe_proxy.is_none() {
        return Err("请先选择可用的探测代理".to_string());
    }
    if !resolved_probe.enabled {
        return Ok(());
    }
    let name = resolved_probe.probe_proxy.as_deref().unwrap_or_default();
    let target_changed = resolved_probe.enabled != committed_probe.enabled
        || resolved_probe.probe_proxy != committed_probe.probe_proxy;
    let should_verify = target_changed || view.probe_targets_revision == Some(current_revision);
    if should_verify
        && !(view.probe_targets_revision == Some(current_revision)
            && view.probe_targets.iter().any(|target| target.name == name))
    {
        return Err("请先选择可用的探测代理".to_string());
    }
    Ok(())
}

fn sync_app_and_clash_segments(
    view: &mut SettingsViewState,
    committed: &config::Settings,
    failed: &FailedSegments,
) {
    if !failed.auto_start {
        view.draft.app.auto_start = committed.app.auto_start;
    }
    if !failed.theme {
        view.draft.app.theme = committed.app.theme;
    }
    if !failed.silent_start {
        view.draft.app.silent_start = committed.app.silent_start;
    }
    if !failed.clash {
        view.draft.clash = committed.clash.clone();
    }
}

fn sync_proxy_segments(
    view: &mut SettingsViewState,
    committed: &config::Settings,
    failed: &FailedSegments,
) {
    if !failed.block_quic_proxy {
        view.draft.proxy.block_quic_proxy = committed.proxy.block_quic_proxy;
    }
    if !failed.bypass_list {
        view.draft.proxy.bypass_list = committed.proxy.bypass_list.clone();
    }
    if !failed.proxy_ingress {
        view.draft.proxy.allow_lan = committed.proxy.allow_lan;
        view.draft.proxy.bind_address = committed.proxy.bind_address.clone();
        view.draft.proxy.port = committed.proxy.port;
        view.text_draft.bind_address = committed.proxy.bind_address.clone();
        view.text_draft.proxy_port = committed.proxy.port.to_string();
    }
}

fn sync_tun_and_probe_segments(
    view: &mut SettingsViewState,
    committed: &config::Settings,
    committed_probe: &probe_config::ProbeConfig,
    failed: &FailedSegments,
) {
    if !failed.tun {
        view.draft.tun = committed.tun.clone();
        view.text_draft.tun_device = committed.tun.device.clone();
        view.text_draft.tun_mtu = committed.tun.mtu.to_string();
    }
    if !failed.probe {
        view.probe_draft = committed_probe.clone();
        view.text_draft.probe_connect_timeout_seconds =
            committed_probe.connect_timeout_seconds.to_string();
        view.text_draft.probe_window_seconds = committed_probe.low_speed.window_seconds.to_string();
        view.text_draft.probe_direct_kb_per_second =
            committed_probe.low_speed.direct_kb_per_second.to_string();
        view.text_draft.probe_proxy_kb_per_second =
            committed_probe.low_speed.proxy_kb_per_second.to_string();
    }
}
