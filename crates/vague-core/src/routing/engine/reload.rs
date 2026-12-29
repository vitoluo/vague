use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use anyhow::{Result, anyhow};

use super::compile::{
    build_batch_ruleset_routing, collect_all_geodata_refs, load_and_parse_rule_yaml,
    prepare_rule_config, rebind_rules_with, recompile_geodata_affected,
};
use super::{CachedRuleSet, CompiledRouting, RoutingEngine};
use crate::dns::split::DnsSplitState;
use crate::probe::skip::{SkipMatcher, collect_skip_geodata_refs};
use crate::routing::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::rebind_geodata_in_expr,
    ruleset::{
        CompiledRuleSet, ParsedRuleSet, collect_ruleset_refs, compile_ruleset, read_local_ruleset,
    },
};

struct LoadedRulesetBatch {
    items: Vec<(String, ParsedRuleSet)>,
    geosites: Vec<GeoSiteQuery>,
    geoips: Vec<String>,
    any_uses_geodata: bool,
}

impl RoutingEngine {
    pub(super) fn reload_all_locked(&self) -> Result<bool> {
        self.reload_all_core_locked(None, |_, _| {})
    }

    pub(super) fn reload_all_with_consumers_locked(
        &self,
        skip_list: &[String],
        dns_cfg: &vague_rule::proxy_config::DnsConfig,
        on_commit: impl FnOnce(Option<SkipMatcher>, Option<DnsSplitState>),
    ) -> Result<bool> {
        self.reload_all_core_locked(Some((skip_list, dns_cfg)), on_commit)
    }

    fn reload_all_core_locked(
        &self,
        consumers: Option<(&[String], &vague_rule::proxy_config::DnsConfig)>,
        on_commit: impl FnOnce(Option<SkipMatcher>, Option<DnsSplitState>),
    ) -> Result<bool> {
        let Some(parsed_config) = load_and_parse_rule_yaml(&self.inner.paths.rule_yaml)? else {
            return Err(anyhow!(
                "规则文件不存在：{}",
                self.inner.paths.rule_yaml.display()
            ));
        };
        let prepared = prepare_rule_config(&self.inner.paths.ruleset_dir, parsed_config);
        let (compiled, skip_matcher, dns_split) = {
            let mut geodata = self
                .inner
                .geodata
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // 直调 reload(All) 未传入活跃消费者列表，须合并既有缓存键避免误清探测/DNS 共享缓存；
            // 传入 consumers 时以活跃规则 ∪ skip_list ∪ dns_cfg 作为精确键集。
            let (mut all_geosites, mut all_geoips) = if consumers.is_some() {
                (Vec::new(), Vec::new())
            } else {
                (geodata.cached_geosite_queries(), geodata.cached_geoip_codes())
            };
            prepared.extend_geodata_refs(&mut all_geosites, &mut all_geoips);
            if let Some((skip_list, dns_cfg)) = consumers {
                extend_consumer_geodata_refs(skip_list, dns_cfg, &mut all_geosites, &mut all_geoips);
            }
            let _ = refresh_geodata(&mut geodata, &all_geosites, &all_geoips, true);
            let compiled = prepared.compile_with_geodata(&geodata);
            let (skip_matcher, dns_split) = match consumers {
                Some((skip_list, dns_cfg)) => (
                    Some(SkipMatcher::compile_entries_with_geodata(skip_list, &geodata)),
                    compile_dns_split_or_warn(dns_cfg, &geodata),
                ),
                None => (None, None),
            };
            (compiled, skip_matcher, dns_split)
        };
        self.inner.routing.store(Arc::new(compiled));
        if consumers.is_some() {
            on_commit(skip_matcher, dns_split);
        }
        Ok(true)
    }

    pub(super) fn reload_rulesets_locked(&self, names: Vec<String>) -> Result<bool> {
        let (seen, unique_names) = dedup_names(names);
        if unique_names.is_empty() {
            return Ok(false);
        }
        let current = self.inner.routing.load_full();
        let batch = self.load_ruleset_batch(&current, unique_names)?;
        if !batch.any_uses_geodata {
            let (updated_cached, updated_compiled) = compile_batch_maps(batch.items, None, false);
            let next = build_batch_ruleset_routing(&current, updated_cached, &updated_compiled);
            self.inner.routing.store(Arc::new(next));
            return Ok(true);
        }
        self.apply_geodata_ruleset_batch(&current, &seen, batch)
    }

    fn load_ruleset_batch(
        &self,
        current: &CompiledRouting,
        unique_names: Vec<String>,
    ) -> Result<LoadedRulesetBatch> {
        let mut items = Vec::with_capacity(unique_names.len());
        let mut geosites = Vec::new();
        let mut geoips = Vec::new();
        let mut any_uses_geodata = false;
        for name in unique_names {
            let Some(provider) = current.parsed_config.providers.get(&name) else {
                return Err(anyhow!("未找到规则集：{name}"));
            };
            let parsed_set = read_local_ruleset(&self.inner.paths.ruleset_dir, provider)?;
            collect_ruleset_refs(&parsed_set, &mut geosites, &mut geoips);
            any_uses_geodata |= parsed_set.uses_geodata();
            items.push((name, parsed_set));
        }
        Ok(LoadedRulesetBatch {
            items,
            geosites,
            geoips,
            any_uses_geodata,
        })
    }

    fn apply_geodata_ruleset_batch(
        &self,
        current: &CompiledRouting,
        seen: &HashSet<String>,
        batch: LoadedRulesetBatch,
    ) -> Result<bool> {
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gs_inv = !batch.geosites.is_empty() && geodata.ensure_geosites(&batch.geosites);
        let gi_inv = !batch.geoips.is_empty() && geodata.ensure_geoips(&batch.geoips);
        if !gs_inv && !gi_inv {
            let (updated_cached, updated_compiled) =
                compile_batch_maps(batch.items, Some(&geodata), true);
            drop(geodata);
            let next = build_batch_ruleset_routing(current, updated_cached, &updated_compiled);
            self.inner.routing.store(Arc::new(next));
            return Ok(true);
        }
        let next = rebuild_with_reloaded_geodata(current, seen, batch, &mut geodata, gs_inv, gi_inv);
        drop(geodata);
        self.inner.routing.store(Arc::new(next));
        Ok(true)
    }

    pub(super) fn reload_geodata_locked(&self, force: bool) -> bool {
        let current = self.inner.routing.load_full();
        let (all_geosites, all_geoips) = collect_all_geodata_refs(&current, None);
        if all_geosites.is_empty() && all_geoips.is_empty() {
            return false;
        }
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (gs_changed, gi_changed) = refresh_geodata(&mut geodata, &all_geosites, &all_geoips, force);
        if !gs_changed && !gi_changed {
            return false;
        }
        let next = recompile_geodata_affected(&current, &geodata, gs_changed, gi_changed);
        drop(geodata);
        self.inner.routing.store(Arc::new(next));
        true
    }

    pub(super) fn reload_geodata_with_consumers_locked(
        &self,
        force: bool,
        skip_list: &[String],
        dns_cfg: &vague_rule::proxy_config::DnsConfig,
        on_commit: impl FnOnce(Option<SkipMatcher>, Option<DnsSplitState>),
    ) -> bool {
        let current = self.inner.routing.load_full();
        let (mut all_geosites, mut all_geoips) = collect_all_geodata_refs(&current, None);
        extend_consumer_geodata_refs(skip_list, dns_cfg, &mut all_geosites, &mut all_geoips);
        if all_geosites.is_empty() && all_geoips.is_empty() {
            return false;
        }
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (gs_changed, gi_changed) =
            refresh_geodata(&mut geodata, &all_geosites, &all_geoips, force);
        if !gs_changed && !gi_changed {
            return false;
        }
        let next = recompile_geodata_affected(&current, &geodata, gs_changed, gi_changed);
        let skip_matcher = SkipMatcher::compile_entries_with_geodata(skip_list, &geodata);
        let dns_split = compile_dns_split_or_warn(dns_cfg, &geodata);
        drop(geodata);
        self.inner.routing.store(Arc::new(next));
        on_commit(Some(skip_matcher), dns_split);
        true
    }
}

fn extend_consumer_geodata_refs(
    skip_list: &[String],
    dns_cfg: &vague_rule::proxy_config::DnsConfig,
    geosites: &mut Vec<GeoSiteQuery>,
    geoips: &mut Vec<String>,
) {
    collect_skip_geodata_refs(skip_list, geosites, geoips);
    geosites.extend(DnsSplitState::collect_geosite_queries(dns_cfg));
    geoips.push("cn".to_owned());
}

fn compile_dns_split_or_warn(
    dns_cfg: &vague_rule::proxy_config::DnsConfig,
    geodata: &GeoDataStore,
) -> Option<DnsSplitState> {
    match DnsSplitState::from_config_with_geodata(dns_cfg, geodata) {
        Ok(state) => Some(state),
        Err(error) => {
            crate::log::warning(format_args!(
                "GeoData 重载后重编 DNS 分流状态失败，保留旧状态：{error}"
            ));
            None
        }
    }
}

fn dedup_names(names: Vec<String>) -> (HashSet<String>, Vec<String>) {
    let mut seen = HashSet::with_capacity(names.len());
    let mut unique = Vec::with_capacity(names.len());
    for name in names {
        if seen.insert(name.clone()) {
            unique.push(name);
        }
    }
    (seen, unique)
}

fn compile_batch_maps(
    items: Vec<(String, ParsedRuleSet)>,
    geodata: Option<&GeoDataStore>,
    track_geodata_dep: bool,
) -> (
    HashMap<String, Arc<CachedRuleSet>>,
    HashMap<String, Arc<CompiledRuleSet>>,
) {
    let mut updated_cached = HashMap::with_capacity(items.len());
    let mut updated_compiled = HashMap::with_capacity(items.len());
    for (name, parsed_set) in items {
        let compiled = Arc::new(compile_ruleset(&parsed_set, geodata));
        let geodata_dependent_parsed =
            (track_geodata_dep && parsed_set.uses_geodata()).then(|| Arc::new(parsed_set));
        updated_compiled.insert(name.clone(), Arc::clone(&compiled));
        updated_cached.insert(
            name,
            Arc::new(CachedRuleSet {
                compiled,
                geodata_dependent_parsed,
            }),
        );
    }
    (updated_cached, updated_compiled)
}

fn rebuild_with_reloaded_geodata(
    current: &CompiledRouting,
    seen: &HashSet<String>,
    batch: LoadedRulesetBatch,
    geodata: &mut GeoDataStore,
    gs_inv: bool,
    gi_inv: bool,
) -> CompiledRouting {
    let (mut all_geosites, mut all_geoips) = collect_all_geodata_refs(current, Some(seen));
    all_geosites.extend(batch.geosites);
    all_geoips.extend(batch.geoips);
    let gs_reloaded = !all_geosites.is_empty() && geodata.ensure_geosites(&all_geosites);
    let gi_reloaded = !all_geoips.is_empty() && geodata.ensure_geoips(&all_geoips);
    let gs_changed = gs_inv || gs_reloaded;
    let gi_changed = gi_inv || gi_reloaded;
    let mut rulesets = recompile_existing_other_rulesets(current, seen, geodata);
    let (updated_cached, mut updated_rulesets) =
        compile_batch_maps(batch.items, Some(geodata), true);
    for (rs_name, cached) in &rulesets {
        if !seen.contains(rs_name) && cached.geodata_dependent_parsed.is_some() {
            updated_rulesets.insert(rs_name.clone(), Arc::clone(&cached.compiled));
        }
    }
    rulesets.extend(updated_cached);
    let (compiled_rules, snapshot) = rebind_rules_with(&current.compiled_rules, |expr| {
        rebind_geodata_in_expr(expr, Some(geodata), gs_changed, gi_changed, &updated_rulesets)
    });
    CompiledRouting {
        parsed_config: Arc::clone(&current.parsed_config),
        rule_geosites: Arc::clone(&current.rule_geosites),
        rule_geoips: Arc::clone(&current.rule_geoips),
        rulesets,
        compiled_rules,
        snapshot,
    }
}

fn recompile_existing_other_rulesets(
    current: &CompiledRouting,
    seen: &HashSet<String>,
    geodata: &GeoDataStore,
) -> HashMap<String, Arc<CachedRuleSet>> {
    let mut rulesets = HashMap::with_capacity(current.rulesets.len());
    for (rs_name, cached) in &current.rulesets {
        if seen.contains(rs_name) {
            continue;
        }
        let next = if let Some(parsed) = cached.geodata_dependent_parsed.as_ref() {
            Arc::new(CachedRuleSet {
                compiled: Arc::new(compile_ruleset(parsed, Some(geodata))),
                geodata_dependent_parsed: Some(Arc::clone(parsed)),
            })
        } else {
            Arc::clone(cached)
        };
        rulesets.insert(rs_name.clone(), next);
    }
    rulesets
}

fn refresh_geodata(
    geodata: &mut GeoDataStore,
    all_geosites: &[GeoSiteQuery],
    all_geoips: &[String],
    force: bool,
) -> (bool, bool) {
    if force {
        (
            !all_geosites.is_empty() && geodata.reload_geosites(all_geosites),
            !all_geoips.is_empty() && geodata.reload_geoips(all_geoips),
        )
    } else {
        (
            !all_geosites.is_empty() && geodata.ensure_geosites(all_geosites),
            !all_geoips.is_empty() && geodata.ensure_geoips(all_geoips),
        )
    }
}

#[cfg(test)]
#[path = "reload_test.rs"]
mod tests;
