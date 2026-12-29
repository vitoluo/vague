use anyhow::Result;

pub use vague_rule::parser::{
    ParsedExpr, ParsedRule, ParsedRuleConfig, ParsedRuleProvider, RuleAction, RuleProviderType,
    RuleSetBehavior, RuleSetFormat, find_matching_paren, split_top_level_sub_rules,
};

/// 解析 `data/rule.yaml` 原文，跳过不支持或语法无效的规则并记录 warning。
pub fn parse_rule_yaml(yaml: &str) -> Result<ParsedRuleConfig> {
    vague_rule::parser::parse_rule_yaml_with_warnings(yaml, &mut crate::log::warning)
}
