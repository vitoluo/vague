use super::{PolicyRule, RULE_TABLE_COMPAT, rule_message, rule_table_header};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};

#[test]
fn uses_compatibility_table_id_for_extended_tables() {
    assert_eq!(rule_table_header(255), 255);
    assert_eq!(rule_table_header(256), RULE_TABLE_COMPAT as u8);
    assert_eq!(rule_table_header(10_000), RULE_TABLE_COMPAT as u8);
}

#[test]
fn request_uses_the_selected_family_and_table() {
    let policy = PolicyRule {
        ipv4: true,
        table: 500,
        priority: 9_000,
        destination: None,
        install: true,
    };
    let request = rule_message(&policy);

    assert_eq!(request.header.family, AddressFamily::Inet);
    assert_eq!(request.header.table, RULE_TABLE_COMPAT as u8);
    assert_eq!(request.header.action, RuleAction::ToTable);
    assert!(
        request
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RuleAttribute::Table(500)))
    );
}
