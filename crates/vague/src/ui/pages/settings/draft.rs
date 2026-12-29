// 设置页草稿模型：含新版探测低速与高级设置字段（收起态下仍正常解析与校验）。

use crate::config::{probe as probe_config, proxy_config};

use super::SettingsViewState;
use super::apply::FailedSegments;
use super::validation::{
    parse_clash_ech_input, parse_dns_server_input, parse_probe_ratio, parse_probe_value,
    parse_proxy_port, parse_tun_mtu, tun_device_or_default, validate_bypass_list,
    validate_tun_settings,
};

/// 文本输入框原始草稿，用于保留尚未合法的编辑内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextDraft {
    pub(super) tun_device: String,
    pub(super) tun_mtu: String,
    pub(super) tun_fake_ipv4_pool: String,
    pub(super) tun_fake_ipv6_pool: String,
    pub(super) bind_address: String,
    pub(super) proxy_port: String,
    pub(super) dns_default: String,
    pub(super) dns_polluted: String,
    pub(super) dns_clash_ech: String,
    pub(super) geodata_geoip_url: String,
    pub(super) geodata_geosite_url: String,
    pub(super) geodata_update_interval_days: String,
    pub(super) probe_connect_timeout_seconds: String,
    pub(super) probe_window_seconds: String,
    pub(super) probe_direct_kb_per_second: String,
    pub(super) probe_proxy_speed_ratio: String,
    pub(super) probe_min_proxy_kb_per_second: String,
    pub(super) probe_subdomain_aggregate_threshold: String,
    pub(super) probe_auto_skip_ttl_days: String,
}

impl TextDraft {
    pub(super) fn from_settings(
        settings: &proxy_config::ProxyConfig,
        probe: &probe_config::ProbeConfig,
    ) -> Self {
        Self {
            tun_device: settings.tun.device.clone(),
            tun_mtu: settings.tun.mtu.to_string(),
            tun_fake_ipv4_pool: settings.tun.fake_ipv4_pool.clone(),
            tun_fake_ipv6_pool: settings.tun.fake_ipv6_pool.clone(),
            bind_address: settings.proxy.bind_address.clone(),
            proxy_port: settings.proxy.port.to_string(),
            dns_default: settings.dns.default_dns.join(", "),
            dns_polluted: settings.dns.polluted_dns.join(", "),
            dns_clash_ech: settings.dns.clash_ech_dns.join(", "),
            geodata_geoip_url: settings.geodata.geoip_url.clone(),
            geodata_geosite_url: settings.geodata.geosite_url.clone(),
            geodata_update_interval_days: settings.geodata.update_interval_days.to_string(),
            probe_connect_timeout_seconds: probe.connect_timeout_seconds.to_string(),
            probe_window_seconds: probe.low_speed.window_seconds.to_string(),
            probe_direct_kb_per_second: probe.low_speed.direct_kb_per_second.to_string(),
            probe_proxy_speed_ratio: probe.low_speed.proxy_speed_ratio.to_string(),
            probe_min_proxy_kb_per_second: probe.low_speed.min_proxy_kb_per_second.to_string(),
            probe_subdomain_aggregate_threshold: probe.subdomain_aggregate_threshold.to_string(),
            probe_auto_skip_ttl_days: probe.auto_skip_ttl_days.to_string(),
        }
    }
}

impl SettingsViewState {
    pub(super) fn load_draft_from(
        &mut self,
        committed: &proxy_config::ProxyConfig,
        committed_probe: &probe_config::ProbeConfig,
    ) {
        self.proxy_draft = committed.clone();
        self.probe_draft = committed_probe.clone();
        self.text_draft = TextDraft::from_settings(committed, committed_probe);
        self.settings_dirty = false;
    }

    pub(super) fn resolve_probe_draft(
        &self,
        committed_probe: &probe_config::ProbeConfig,
    ) -> Result<probe_config::ProbeConfig, String> {
        let mut probe = self.probe_draft.clone();
        probe.connect_timeout_seconds =
            parse_probe_value(&self.text_draft.probe_connect_timeout_seconds)
                .ok_or_else(|| "连接超时必须为 1 到 10 的整数".to_string())?;
        // 高级设置折叠区仅控制 UI 显隐，收起态下仍必须正常解析并经 validate_limits 校验。
        probe.subdomain_aggregate_threshold =
            parse_probe_value(&self.text_draft.probe_subdomain_aggregate_threshold)
                .ok_or_else(|| "子域名聚合阈值必须为 0 或 >= 2 的整数".to_string())?;
        probe.auto_skip_ttl_days = parse_probe_value(&self.text_draft.probe_auto_skip_ttl_days)
            .ok_or_else(|| "自动跳过记录 TTL 必须为 >= 1 的整数".to_string())?;
        if probe.low_speed.enabled {
            probe.low_speed.window_seconds =
                parse_probe_value(&self.text_draft.probe_window_seconds)
                    .ok_or_else(|| "观察时长必须为非负整数".to_string())?;
            probe.low_speed.direct_kb_per_second =
                parse_probe_value(&self.text_draft.probe_direct_kb_per_second)
                    .ok_or_else(|| "直连低速阈值必须为非负整数".to_string())?;
            probe.low_speed.proxy_speed_ratio =
                parse_probe_ratio(&self.text_draft.probe_proxy_speed_ratio)
                    .ok_or_else(|| "代理加速倍数必须为有效数字".to_string())?;
            probe.low_speed.min_proxy_kb_per_second =
                parse_probe_value(&self.text_draft.probe_min_proxy_kb_per_second)
                    .ok_or_else(|| "代理保底速率必须为非负整数".to_string())?;
        } else {
            probe.low_speed.window_seconds =
                parse_probe_value(&self.text_draft.probe_window_seconds)
                    .filter(|value| *value >= 3)
                    .unwrap_or(committed_probe.low_speed.window_seconds);
            let parsed = parse_probe_value(&self.text_draft.probe_direct_kb_per_second)
                .zip(parse_probe_ratio(&self.text_draft.probe_proxy_speed_ratio))
                .zip(parse_probe_value(
                    &self.text_draft.probe_min_proxy_kb_per_second,
                ));
            let (direct, ratio, min_proxy) = match parsed {
                Some(((direct, ratio), min_proxy))
                    if direct >= 1 && ratio > 1.0 && ratio <= 20.0 && min_proxy >= direct =>
                {
                    (direct, ratio, min_proxy)
                }
                _ => (
                    committed_probe.low_speed.direct_kb_per_second,
                    committed_probe.low_speed.proxy_speed_ratio,
                    committed_probe.low_speed.min_proxy_kb_per_second,
                ),
            };
            probe.low_speed.direct_kb_per_second = direct;
            probe.low_speed.proxy_speed_ratio = ratio;
            probe.low_speed.min_proxy_kb_per_second = min_proxy;
        }
        probe_config::normalize(&mut probe);
        probe_config::validate_limits(&probe)?;
        Ok(probe)
    }

    pub(super) fn resolve_draft_settings(
        &self,
        committed_probe: &probe_config::ProbeConfig,
    ) -> Result<(proxy_config::ProxyConfig, probe_config::ProbeConfig), String> {
        let mut resolved = self.proxy_draft.clone();
        if resolved.proxy.allow_lan {
            let bind_address = self.text_draft.bind_address.trim();
            if proxy_config::parse_bind_address(true, bind_address).is_err() {
                return Err("监听地址必须是 * 或有效的 IPv4、IPv6 地址".to_string());
            }
            resolved.proxy.bind_address = bind_address.to_string();
        }
        resolved.proxy.port = parse_proxy_port(&self.text_draft.proxy_port)?;
        validate_bypass_list(&resolved.proxy.bypass_list)?;

        resolved.tun.device = tun_device_or_default(&self.text_draft.tun_device);
        resolved.tun.mtu = parse_tun_mtu(&self.text_draft.tun_mtu)?;
        resolved.tun.fake_ipv4_pool =
            vague_rule::proxy_config::parse_fake_ipv4_pool(&self.text_draft.tun_fake_ipv4_pool)?
                .to_string();
        resolved.tun.fake_ipv6_pool =
            vague_rule::proxy_config::parse_fake_ipv6_pool(&self.text_draft.tun_fake_ipv6_pool)?
                .to_string();
        validate_tun_settings(&resolved.tun)?;

        resolved.dns.default_dns = parse_dns_server_input("默认 DNS", &self.text_draft.dns_default)?;
        resolved.dns.polluted_dns =
            parse_dns_server_input("防污染 DNS", &self.text_draft.dns_polluted)?;
        resolved.dns.clash_ech_dns = parse_clash_ech_input(&self.text_draft.dns_clash_ech)?;
        resolved.dns.direct_domains =
            vague_rule::proxy_config::normalize_dns_domain_list(&resolved.dns.direct_domains);
        resolved.dns.polluted_domains =
            vague_rule::proxy_config::normalize_dns_domain_list(&resolved.dns.polluted_domains);

        resolved.geodata.geoip_url =
            vague_rule::proxy_config::validate_geodata_url(&self.text_draft.geodata_geoip_url)
                .map_err(|err| format!("geoip 下载地址无效：{err}"))?;
        resolved.geodata.geosite_url =
            vague_rule::proxy_config::validate_geodata_url(&self.text_draft.geodata_geosite_url)
                .map_err(|err| format!("geosite 下载地址无效：{err}"))?;
        let max_days = vague_rule::proxy_config::GEODATA_MAX_UPDATE_INTERVAL_DAYS;
        let interval_days = self
            .text_draft
            .geodata_update_interval_days
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("自动更新周期必须为 0 到 {max_days} 的整数"))?;
        if interval_days > max_days {
            return Err(format!("自动更新周期必须为 0 到 {max_days} 的整数"));
        }
        resolved.geodata.update_interval_days = interval_days;

        let resolved_probe = self.resolve_probe_draft(committed_probe)?;
        Ok((resolved, resolved_probe))
    }

    pub(super) fn recompute_dirty(
        &mut self,
        committed: &proxy_config::ProxyConfig,
        committed_probe: &probe_config::ProbeConfig,
    ) -> bool {
        let (dirty, validation_error) = match self.resolve_draft_settings(committed_probe) {
            Ok((mut resolved, resolved_probe)) => {
                // routing_mode 归属主页/托盘即时切换，避免导致设置页误报未保存脏态。
                resolved.routing_mode = committed.routing_mode;
                (resolved != *committed || resolved_probe != *committed_probe, None)
            }
            Err(error) => (true, Some(error)),
        };
        self.settings_dirty = dirty;
        self.validation_error = validation_error;
        dirty
    }

    pub(super) fn sync_committed_segments(
        &mut self,
        committed: &proxy_config::ProxyConfig,
        committed_probe: &probe_config::ProbeConfig,
        failed: &FailedSegments,
    ) {
        if !failed.block_quic_proxy {
            self.proxy_draft.proxy.block_quic_proxy = committed.proxy.block_quic_proxy;
        }
        if !failed.bypass_list {
            self.proxy_draft.proxy.bypass_list = committed.proxy.bypass_list.clone();
        }
        if !failed.proxy_ingress {
            self.proxy_draft.proxy.allow_lan = committed.proxy.allow_lan;
            self.proxy_draft.proxy.bind_address = committed.proxy.bind_address.clone();
            self.proxy_draft.proxy.port = committed.proxy.port;
            self.text_draft.bind_address = committed.proxy.bind_address.clone();
            self.text_draft.proxy_port = committed.proxy.port.to_string();
        }
        if !failed.tun {
            self.proxy_draft.tun = committed.tun.clone();
            self.text_draft.tun_device = committed.tun.device.clone();
            self.text_draft.tun_mtu = committed.tun.mtu.to_string();
            self.text_draft.tun_fake_ipv4_pool = committed.tun.fake_ipv4_pool.clone();
            self.text_draft.tun_fake_ipv6_pool = committed.tun.fake_ipv6_pool.clone();
        }
        if !failed.dns {
            self.proxy_draft.dns = committed.dns.clone();
            self.text_draft.dns_default = committed.dns.default_dns.join(", ");
            self.text_draft.dns_polluted = committed.dns.polluted_dns.join(", ");
            self.text_draft.dns_clash_ech = committed.dns.clash_ech_dns.join(", ");
        }
        if !failed.geodata {
            self.proxy_draft.geodata = committed.geodata.clone();
            self.text_draft.geodata_geoip_url = committed.geodata.geoip_url.clone();
            self.text_draft.geodata_geosite_url = committed.geodata.geosite_url.clone();
            self.text_draft.geodata_update_interval_days =
                committed.geodata.update_interval_days.to_string();
        }
        if !failed.probe {
            self.probe_draft = committed_probe.clone();
            self.text_draft.probe_connect_timeout_seconds =
                committed_probe.connect_timeout_seconds.to_string();
            self.text_draft.probe_window_seconds =
                committed_probe.low_speed.window_seconds.to_string();
            self.text_draft.probe_direct_kb_per_second =
                committed_probe.low_speed.direct_kb_per_second.to_string();
            self.text_draft.probe_proxy_speed_ratio =
                committed_probe.low_speed.proxy_speed_ratio.to_string();
            self.text_draft.probe_min_proxy_kb_per_second =
                committed_probe.low_speed.min_proxy_kb_per_second.to_string();
            self.text_draft.probe_subdomain_aggregate_threshold =
                committed_probe.subdomain_aggregate_threshold.to_string();
            self.text_draft.probe_auto_skip_ttl_days =
                committed_probe.auto_skip_ttl_days.to_string();
        }
        self.recompute_dirty(committed, committed_probe);
    }
}
