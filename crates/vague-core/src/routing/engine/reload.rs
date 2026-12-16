use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Result, anyhow};

use super::compile::{
    build_batch_ruleset_routing, collect_all_geodata_refs, compile_from_config,
    load_and_parse_rule_yaml, rebind_rules_with, recompile_geodata_affected,
};
use super::{CachedRuleSet, CompiledRouting, RoutingEngine};
use crate::routing::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::rebind_geodata_in_expr,
    ruleset::{CompiledRuleSet, ParsedRuleSet, read_local_ruleset},
};

struct LoadedRulesetBatch {
    items: Vec<(String, ParsedRuleSet)>,
    geosites: Vec<GeoSiteQuery>,
    geoips: Vec<String>,
    any_uses_geodata: bool,
}

impl RoutingEngine {
    pub(super) fn reload_all_locked(&self) -> Result<bool> {
        let Some(parsed_config) = load_and_parse_rule_yaml(&self.inner.paths.rule_yaml)? else {
            return Err(anyhow!(
                "规则文件不存在：{}",
                self.inner.paths.rule_yaml.display()
            ));
        };
        let compiled = {
            let mut geodata = self
                .inner
                .geodata
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            geodata.invalidate();
            compile_from_config(&self.inner.paths.ruleset_dir, parsed_config, &mut geodata)
        };
        self.inner.routing.store(Arc::new(compiled));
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
            let empty_geodata = GeoDataStore::new(PathBuf::new(), PathBuf::new());
            let (updated_cached, updated_compiled) =
                compile_batch_maps(batch.items, &empty_geodata, false);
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
            parsed_set.collect_refs(&mut geosites, &mut geoips);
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
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let gs_inv = !batch.geosites.is_empty() && geodata.ensure_geosites(&batch.geosites);
        let gi_inv = !batch.geoips.is_empty() && geodata.ensure_geoips(&batch.geoips);
        if !gs_inv && !gi_inv {
            let (updated_cached, updated_compiled) = compile_batch_maps(batch.items, &geodata, true);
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
            if force {
                self.inner
                    .geodata
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .invalidate();
            }
            return false;
        }
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (gs_changed, gi_changed) = refresh_geodata(&mut geodata, &all_geosites, &all_geoips, force);
        if !gs_changed && !gi_changed {
            return false;
        }
        let next = recompile_geodata_affected(&current, &geodata, gs_changed, gi_changed);
        drop(geodata);
        self.inner.routing.store(Arc::new(next));
        true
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
    geodata: &GeoDataStore,
    track_geodata_dep: bool,
) -> (
    HashMap<String, Arc<CachedRuleSet>>,
    HashMap<String, Arc<CompiledRuleSet>>,
) {
    let mut updated_cached = HashMap::with_capacity(items.len());
    let mut updated_compiled = HashMap::with_capacity(items.len());
    for (name, parsed_set) in items {
        let compiled = Arc::new(parsed_set.compile(geodata));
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
    let (updated_cached, mut updated_rulesets) = compile_batch_maps(batch.items, geodata, true);
    for (rs_name, cached) in &rulesets {
        if !seen.contains(rs_name) && cached.geodata_dependent_parsed.is_some() {
            updated_rulesets.insert(rs_name.clone(), Arc::clone(&cached.compiled));
        }
    }
    rulesets.extend(updated_cached);
    let (compiled_rules, snapshot) = rebind_rules_with(&current.compiled_rules, |expr| {
        rebind_geodata_in_expr(expr, geodata, gs_changed, gi_changed, &updated_rulesets)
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
                compiled: Arc::new(parsed.compile(geodata)),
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
