use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::Path,
    sync::Arc,
};

use anyhow::Result;

use super::{CachedRuleSet, CompiledRouting, RuleSnapshotEntry};
use crate::routing::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::{
        CompiledExpr, CompiledRule, collect_expr_refs, compile_rule, compute_rule_snapshot_size,
        rebind_geodata_in_expr,
    },
    parser::{ParsedRuleConfig, parse_rule_yaml},
    ruleset::{
        CompiledRuleSet, ParsedRuleSet, collect_ruleset_refs, compile_ruleset, load_local_ruleset,
    },
};

pub(super) fn load_and_parse_rule_yaml(path: &Path) -> Result<Option<ParsedRuleConfig>> {
    match fs::read_to_string(path) {
        Ok(content) => parse_rule_yaml(&content).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn compile_from_config(
    ruleset_dir: &Path,
    parsed_config: ParsedRuleConfig,
    geodata: &mut GeoDataStore,
) -> CompiledRouting {
    let parsed_rulesets = load_parsed_rulesets(ruleset_dir, &parsed_config);
    let (rule_geosites, rule_geoips) = collect_top_level_geodata(&parsed_config);
    ensure_all_geodata(&rule_geosites, &rule_geoips, &parsed_rulesets, geodata);
    let rulesets = compile_parsed_rulesets(parsed_rulesets, geodata);
    compile_top_level_routing(
        Arc::new(parsed_config),
        Arc::from(rule_geosites),
        Arc::from(rule_geoips),
        rulesets,
        geodata,
    )
}

pub(super) struct PreparedRuleConfig {
    pub(super) parsed_config: ParsedRuleConfig,
    pub(super) parsed_rulesets: HashMap<String, ParsedRuleSet>,
    pub(super) rule_geosites: Vec<GeoSiteQuery>,
    pub(super) rule_geoips: Vec<String>,
}

pub(super) fn prepare_rule_config(
    ruleset_dir: &Path,
    parsed_config: ParsedRuleConfig,
) -> PreparedRuleConfig {
    let parsed_rulesets = load_parsed_rulesets(ruleset_dir, &parsed_config);
    let (rule_geosites, rule_geoips) = collect_top_level_geodata(&parsed_config);
    PreparedRuleConfig {
        parsed_config,
        parsed_rulesets,
        rule_geosites,
        rule_geoips,
    }
}

impl PreparedRuleConfig {
    pub(super) fn extend_geodata_refs(
        &self,
        geosites: &mut Vec<GeoSiteQuery>,
        geoips: &mut Vec<String>,
    ) {
        geosites.extend(self.rule_geosites.iter().cloned());
        geoips.extend(self.rule_geoips.iter().cloned());
        for ruleset in self.parsed_rulesets.values() {
            collect_ruleset_refs(ruleset, geosites, geoips);
        }
    }

    pub(super) fn compile_with_geodata(self, geodata: &GeoDataStore) -> CompiledRouting {
        let rulesets = compile_parsed_rulesets(self.parsed_rulesets, geodata);
        compile_top_level_routing(
            Arc::new(self.parsed_config),
            Arc::from(self.rule_geosites),
            Arc::from(self.rule_geoips),
            rulesets,
            geodata,
        )
    }
}

fn load_parsed_rulesets(
    ruleset_dir: &Path,
    parsed_config: &ParsedRuleConfig,
) -> HashMap<String, ParsedRuleSet> {
    let mut parsed_rulesets = HashMap::new();
    for (name, provider) in &parsed_config.providers {
        if let Some(parsed_set) = load_local_ruleset(ruleset_dir, provider) {
            parsed_rulesets.insert(name.clone(), parsed_set);
        }
    }
    parsed_rulesets
}

fn collect_top_level_geodata(parsed_config: &ParsedRuleConfig) -> (Vec<GeoSiteQuery>, Vec<String>) {
    let mut rule_geosites = Vec::new();
    let mut rule_geoips = Vec::new();
    let mut ignored_rulesets = HashSet::new();
    for rule in &parsed_config.rules {
        collect_expr_refs(
            &rule.expr,
            &mut rule_geosites,
            &mut rule_geoips,
            &mut ignored_rulesets,
        );
    }
    (rule_geosites, rule_geoips)
}

fn ensure_all_geodata(
    rule_geosites: &[GeoSiteQuery],
    rule_geoips: &[String],
    parsed_rulesets: &HashMap<String, ParsedRuleSet>,
    geodata: &mut GeoDataStore,
) {
    let mut all_geosites = rule_geosites.to_vec();
    let mut all_geoips = rule_geoips.to_vec();
    for ruleset in parsed_rulesets.values() {
        collect_ruleset_refs(ruleset, &mut all_geosites, &mut all_geoips);
    }
    geodata.ensure_geosites(&all_geosites);
    geodata.ensure_geoips(&all_geoips);
}

fn compile_parsed_rulesets(
    parsed_rulesets: HashMap<String, ParsedRuleSet>,
    geodata: &GeoDataStore,
) -> HashMap<String, Arc<CachedRuleSet>> {
    let mut rulesets = HashMap::with_capacity(parsed_rulesets.len());
    for (name, parsed_set) in parsed_rulesets {
        let compiled = Arc::new(compile_ruleset(&parsed_set, Some(geodata)));
        let geodata_dependent_parsed = parsed_set.uses_geodata().then(|| Arc::new(parsed_set));
        rulesets.insert(
            name,
            Arc::new(CachedRuleSet {
                compiled,
                geodata_dependent_parsed,
            }),
        );
    }
    rulesets
}

fn compile_top_level_routing(
    parsed_config: Arc<ParsedRuleConfig>,
    rule_geosites: Arc<[GeoSiteQuery]>,
    rule_geoips: Arc<[String]>,
    rulesets: HashMap<String, Arc<CachedRuleSet>>,
    geodata: &GeoDataStore,
) -> CompiledRouting {
    let compiled_rulesets: HashMap<String, Arc<CompiledRuleSet>> = rulesets
        .iter()
        .map(|(name, cached)| (name.clone(), Arc::clone(&cached.compiled)))
        .collect();
    let mut compiled_rules = Vec::with_capacity(parsed_config.rules.len());
    let mut snapshot = Vec::with_capacity(parsed_config.rules.len());
    for rule in &parsed_config.rules {
        if let Some(compiled) = compile_rule(rule, geodata, &compiled_rulesets) {
            snapshot.push(RuleSnapshotEntry {
                index: compiled_rules.len(),
                rule_type: compiled.rule_type.clone(),
                payload: compiled.payload.clone(),
                outbound: compiled.action.as_outbound().to_owned(),
                size: compiled.snapshot_size,
            });
            compiled_rules.push(Arc::new(compiled));
        }
    }
    CompiledRouting {
        parsed_config,
        rule_geosites,
        rule_geoips,
        rulesets,
        compiled_rules,
        snapshot,
    }
}

pub(super) fn rebind_rules_with<F>(
    existing_rules: &[Arc<CompiledRule>],
    mut rebind_expr: F,
) -> (Vec<Arc<CompiledRule>>, Vec<RuleSnapshotEntry>)
where
    F: FnMut(&CompiledExpr) -> Option<CompiledExpr>,
{
    let mut compiled_rules = Vec::with_capacity(existing_rules.len());
    let mut snapshot = Vec::with_capacity(existing_rules.len());
    for rule in existing_rules {
        let next_rule = if let Some(expr) = rebind_expr(&rule.expr) {
            let snapshot_size = compute_rule_snapshot_size(&expr);
            Arc::new(CompiledRule {
                rule_type: rule.rule_type.clone(),
                payload: rule.payload.clone(),
                action: rule.action.clone(),
                expr,
                snapshot_size,
            })
        } else {
            Arc::clone(rule)
        };
        snapshot.push(RuleSnapshotEntry {
            index: compiled_rules.len(),
            rule_type: next_rule.rule_type.clone(),
            payload: next_rule.payload.clone(),
            outbound: next_rule.action.as_outbound().to_owned(),
            size: next_rule.snapshot_size,
        });
        compiled_rules.push(next_rule);
    }
    (compiled_rules, snapshot)
}

pub(super) fn build_batch_ruleset_routing(
    current: &CompiledRouting,
    updated_cached: HashMap<String, Arc<CachedRuleSet>>,
    updated_compiled: &HashMap<String, Arc<CompiledRuleSet>>,
) -> CompiledRouting {
    let mut rulesets = current.rulesets.clone();
    rulesets.extend(updated_cached);
    let (compiled_rules, snapshot) = rebind_rules_with(&current.compiled_rules, |expr| {
        rebind_geodata_in_expr(expr, None, false, false, updated_compiled)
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

pub(super) fn collect_all_geodata_refs(
    current: &CompiledRouting,
    exclude_rulesets: Option<&HashSet<String>>,
) -> (Vec<GeoSiteQuery>, Vec<String>) {
    let mut all_geosites = current.rule_geosites.to_vec();
    let mut all_geoips = current.rule_geoips.to_vec();
    for (rs_name, cached) in &current.rulesets {
        if exclude_rulesets.is_some_and(|excluded| excluded.contains(rs_name)) {
            continue;
        }
        if let Some(parsed) = cached.geodata_dependent_parsed.as_ref() {
            collect_ruleset_refs(parsed, &mut all_geosites, &mut all_geoips);
        }
    }
    (all_geosites, all_geoips)
}

pub(super) fn recompile_geodata_affected(
    current: &CompiledRouting,
    geodata: &GeoDataStore,
    geosite_changed: bool,
    geoip_changed: bool,
) -> CompiledRouting {
    let mut rulesets = HashMap::with_capacity(current.rulesets.len());
    let mut updated_rulesets = HashMap::new();
    for (rs_name, cached) in &current.rulesets {
        if let Some(parsed) = cached.geodata_dependent_parsed.as_ref() {
            let recompiled = Arc::new(compile_ruleset(parsed, Some(geodata)));
            updated_rulesets.insert(rs_name.clone(), Arc::clone(&recompiled));
            rulesets.insert(
                rs_name.clone(),
                Arc::new(CachedRuleSet {
                    compiled: recompiled,
                    geodata_dependent_parsed: Some(Arc::clone(parsed)),
                }),
            );
        } else {
            rulesets.insert(rs_name.clone(), Arc::clone(cached));
        }
    }
    let (compiled_rules, snapshot) = rebind_rules_with(&current.compiled_rules, |expr| {
        rebind_geodata_in_expr(
            expr,
            Some(geodata),
            geosite_changed,
            geoip_changed,
            &updated_rulesets,
        )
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

#[cfg(test)]
#[path = "compile_test.rs"]
mod tests;
