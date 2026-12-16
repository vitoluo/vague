use std::{net::IpAddr, path::Path, sync::Arc};

use ipnet::IpNet;

use super::{
    InboundKind, MatchSource, RouteAction, RouteDecision, RouteRequest, RoutingEngine, TrackPolicy,
    TunExclusions,
};
use crate::routing::{
    matcher::{EvalContext, eval_expr},
    process_exclusion::FlowProtocol,
    protocol,
    resolver::IpFamily,
};

pub(super) fn resolve_track_policy(source: MatchSource, action: &RouteAction) -> TrackPolicy {
    if source == MatchSource::TunProcessExclusion
        || matches!(action, RouteAction::Reject | RouteAction::RejectDrop)
    {
        TrackPolicy::Untracked
    } else {
        TrackPolicy::Tracked
    }
}

pub(super) fn apply_quic_block_policy(
    decision: &mut RouteDecision,
    request: &RouteRequest<'_>,
    block_quic_proxy: bool,
) {
    if matches!(decision.action, RouteAction::Proxy(_))
        && request.protocol == FlowProtocol::Udp
        && block_quic_proxy
        && request
            .udp_payload
            .is_some_and(protocol::is_quic_long_header)
    {
        decision.action = RouteAction::Reject;
        decision.source = MatchSource::QuicBlock;
        decision.rule_type = "PROTOCOL".to_owned();
        decision.rule_payload = "QUIC".to_owned();
        decision.outbound = "REJECT".to_owned();
        decision.track_policy = resolve_track_policy(MatchSource::QuicBlock, &RouteAction::Reject);
    }
}

impl RoutingEngine {
    pub(super) async fn route_rule_mode<'b>(
        &self,
        request: &RouteRequest<'_>,
        mut ctx: EvalContext<'b>,
    ) -> RouteDecision {
        if let Some(decision) = self.match_temp_probe_decision(request, &ctx) {
            return decision;
        }
        let compiled = self.inner.routing.load_full();
        let mut matched_rule = None;
        for rule in &compiled.compiled_rules {
            if eval_expr(&rule.expr, &mut ctx).await {
                matched_rule = Some(Arc::clone(rule));
                break;
            }
        }
        let resolved_ips = ctx.into_resolved_ips();
        match matched_rule {
            Some(rule) => RouteDecision {
                track_policy: resolve_track_policy(MatchSource::Rule, &rule.action),
                action: rule.action.clone(),
                source: MatchSource::Rule,
                rule_type: rule.rule_type.clone(),
                rule_payload: rule.payload.clone(),
                outbound: rule.action.as_outbound().to_owned(),
                resolved_ips,
            },
            None => RouteDecision {
                action: RouteAction::Direct,
                source: MatchSource::Fallback,
                rule_type: "FALLBACK".to_owned(),
                rule_payload: String::new(),
                outbound: "DIRECT".to_owned(),
                resolved_ips,
                track_policy: resolve_track_policy(MatchSource::Fallback, &RouteAction::Direct),
            },
        }
    }

    fn match_temp_probe_decision(
        &self,
        request: &RouteRequest<'_>,
        ctx: &EvalContext<'_>,
    ) -> Option<RouteDecision> {
        if !matches!(request.inbound, InboundKind::Http | InboundKind::Tun) {
            return None;
        }
        let (target, group) = self
            .inner
            .temp_probe_routes
            .match_request(request.domain.as_deref(), request.dst_ip)?;
        let action = RouteAction::Proxy(group.clone());
        let track_policy = resolve_track_policy(MatchSource::TempProbe, &action);
        Some(RouteDecision {
            action,
            source: MatchSource::TempProbe,
            rule_type: "TEMP-PROBE".to_owned(),
            rule_payload: target.to_string(),
            outbound: group,
            resolved_ips: ctx.resolved_ips().clone(),
            track_policy,
        })
    }

    pub(super) async fn check_tun_exclusions<'b>(
        &self,
        request: &RouteRequest<'_>,
        ctx: &mut EvalContext<'b>,
    ) -> Option<RouteDecision> {
        let exclusions = self.inner.tun_exclusions.load_full();
        if let Some(decision) = check_tun_process_exclusion(&exclusions, request, ctx) {
            return Some(decision);
        }
        check_tun_address_exclusion(&exclusions, request, ctx).await
    }
}

fn check_tun_process_exclusion(
    exclusions: &TunExclusions,
    request: &RouteRequest<'_>,
    ctx: &EvalContext<'_>,
) -> Option<RouteDecision> {
    if exclusions.process_exclusions.is_empty() {
        return None;
    }
    let name = request.process_name.as_deref()?;
    let matched = exclusions.process_exclusions.contains_name(name)
        || exclusions
            .process_exclusions
            .matches_path(request.process_path.as_deref().map(Path::new));
    matched.then(|| RouteDecision {
        action: RouteAction::Direct,
        source: MatchSource::TunProcessExclusion,
        rule_type: "TUN-EXCLUDE-PROCESS".to_owned(),
        rule_payload: name.to_owned(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: ctx.resolved_ips(),
        track_policy: resolve_track_policy(MatchSource::TunProcessExclusion, &RouteAction::Direct),
    })
}

async fn check_tun_address_exclusion<'b>(
    exclusions: &TunExclusions,
    request: &RouteRequest<'_>,
    ctx: &mut EvalContext<'b>,
) -> Option<RouteDecision> {
    if exclusions.exclude_addresses.is_empty() {
        return None;
    }
    if let Some(ip) = request.dst_ip {
        return find_matching_cidr(&exclusions.exclude_addresses, ip)
            .map(|cidr| tun_addr_decision(cidr, ctx));
    }
    if request.domain.is_some()
        && has_matching_family_cidr(&exclusions.exclude_addresses, request.ip_family_hint)
    {
        let ips = ctx.resolve_ips_for_ip_rule(request.ip_family_hint).await;
        for ip in ips {
            if let Some(cidr) = find_matching_cidr(&exclusions.exclude_addresses, *ip) {
                return Some(tun_addr_decision(cidr, ctx));
            }
        }
    }
    None
}

fn tun_addr_decision(cidr: IpNet, ctx: &EvalContext<'_>) -> RouteDecision {
    RouteDecision {
        action: RouteAction::Direct,
        source: MatchSource::TunAddressExclusion,
        rule_type: "TUN-EXCLUDE-ADDRESS".to_owned(),
        rule_payload: cidr.to_string(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: ctx.resolved_ips(),
        track_policy: resolve_track_policy(MatchSource::TunAddressExclusion, &RouteAction::Direct),
    }
}

fn find_matching_cidr(cidrs: &[IpNet], ip: IpAddr) -> Option<IpNet> {
    cidrs.iter().copied().find(|cidr| cidr.contains(&ip))
}

fn has_matching_family_cidr(cidrs: &[IpNet], family_hint: Option<IpFamily>) -> bool {
    match family_hint {
        Some(IpFamily::V4) => cidrs.iter().any(|cidr| matches!(cidr, IpNet::V4(_))),
        Some(IpFamily::V6) => cidrs.iter().any(|cidr| matches!(cidr, IpNet::V6(_))),
        None => !cidrs.is_empty(),
    }
}

#[cfg(test)]
#[path = "decision_test.rs"]
mod tests;
