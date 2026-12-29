use super::*;
use crate::geosite::{GeoSiteAttrFilter, GeoSiteQuery};

#[test]
fn parses_all_sixteen_rule_types_and_four_action_types() {
    let yaml = r#"
rule-providers:
  MyAds:
    type: http
    behavior: domain
    format: text
    url: https://example.com/ads.txt
    path: ./ads.txt
    interval: 3600
  LocalIps:
    type: file
    behavior: ipcidr
    path: ./ips.yaml
  BadMrs:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/bad.mrs
rules:
  - DOMAIN,exact.example.com,DIRECT
  - DOMAIN-SUFFIX,suffix.example.com,REJECT
  - DOMAIN-KEYWORD,keyword,REJECT-DROP
  - 'DOMAIN-REGEX,^api-\d{1,3}\.example\.com$,ProxyGroup'
  - GEOSITE,category-cdn-!cn@cn@!ads,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,PROXY,NO-RESOLVE
  - GEOIP,CN,DIRECT
  - PROCESS-NAME,curl.exe,DIRECT
  - PROCESS-PATH,C:\Apps\demo.exe,PROXY
  - RULE-SET,MyAds,REJECT,no-resolve
  - RULE-SET,LocalIps,DIRECT
  - AND,((DOMAIN,a.com),(OR,((IP-CIDR,10.0.0.0/8,no-resolve),(NOT,((PROCESS-NAME,bad.exe)))))),PROXY
  - FINAL,DIRECT
  - MATCH,GLOBAL
"#;

    let parsed = parse_rule_yaml(yaml).unwrap();
    assert_eq!(parsed.providers.len(), 2);
    assert!(parsed.providers.contains_key("MyAds"));
    assert!(parsed.providers.contains_key("LocalIps"));
    assert!(!parsed.providers.contains_key("BadMrs"));

    assert_eq!(parsed.rules.len(), 15);
    assert_eq!(parsed.rules[0].action, RuleAction::Direct);
    assert_eq!(parsed.rules[1].action, RuleAction::Reject);
    assert_eq!(parsed.rules[2].action, RuleAction::RejectDrop);
    assert_eq!(
        parsed.rules[3].expr,
        ParsedExpr::DomainRegex(r"^api-\d{1,3}\.example\.com$".to_owned())
    );
    assert_eq!(
        parsed.rules[3].action,
        RuleAction::Proxy("ProxyGroup".to_owned())
    );

    assert_eq!(
        parsed.rules[4].expr,
        ParsedExpr::GeoSite(GeoSiteQuery {
            code: "category-cdn-!cn".to_owned(),
            attrs: vec![
                GeoSiteAttrFilter {
                    name: "cn".to_owned(),
                    negated: false,
                },
                GeoSiteAttrFilter {
                    name: "ads".to_owned(),
                    negated: true,
                },
            ],
        })
    );

    assert_eq!(
        parsed.rules[5].expr,
        ParsedExpr::IpCidr {
            net: "192.168.0.0/16".parse().unwrap(),
            no_resolve: true,
        }
    );
    assert_eq!(parsed.rules[5].payload, "192.168.0.0/16");

    assert_eq!(
        parsed.rules[6].expr,
        ParsedExpr::IpCidr6 {
            net: "2001:db8::/32".parse().unwrap(),
            no_resolve: true,
        }
    );

    assert_eq!(
        parsed.rules[10].expr,
        ParsedExpr::RuleSet {
            name: "MyAds".to_owned(),
            no_resolve: true,
        }
    );
    assert_eq!(parsed.rules[10].payload, "MyAds");

    assert!(matches!(parsed.rules[12].expr, ParsedExpr::And(_)));
    assert_eq!(parsed.rules[13].rule_type, "FINAL");
    assert_eq!(parsed.rules[13].payload, "");
    assert_eq!(parsed.rules[13].expr, ParsedExpr::MatchAll);
    assert_eq!(parsed.rules[14].rule_type, "MATCH");
    assert_eq!(
        parsed.rules[14].action,
        RuleAction::Proxy("GLOBAL".to_owned())
    );
}

#[test]
fn skips_unsupported_invalid_and_too_deep_rules_with_warning() {
    let mut deep = "(DOMAIN,a.com)".to_owned();
    for _ in 0..17 {
        deep = format!("(NOT,({deep}))");
    }
    let yaml = format!(
        r#"
rules:
  - 12345
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - IP-CIDR,not-a-cidr,DIRECT
  - IP-CIDR6,not-a-cidr,DIRECT
  - DOMAIN-REGEX,[unclosed,DIRECT
  - RULE-SET,MissingProvider,DIRECT
  - NOT,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT
  - AND,(),DIRECT
  - NOT,{deep},DIRECT
  - IP-CIDR6,192.168.1.0/24,DIRECT
  - DOMAIN,kept.example,DIRECT
"#
    );

    let mut warnings = Vec::new();
    let parsed = parse_rule_yaml_with_warnings(&yaml, &mut |args| {
        warnings.push(args.to_string());
    })
    .unwrap();
    assert_eq!(parsed.rules.len(), 2);
    assert!(matches!(
        &parsed.rules[0].expr,
        ParsedExpr::IpCidr6 { net, no_resolve: false } if *net == "192.168.1.0/24".parse::<IpNet>().unwrap()
    ));
    assert_eq!(
        parsed.rules[1].expr,
        ParsedExpr::Domain("kept.example".to_owned())
    );
    assert!(warnings.len() >= 9);
}

#[test]
fn parses_classical_sub_rules_and_rejects_nested_ruleset_or_match() {
    assert!(matches!(
        parse_classical_rule_line("DOMAIN-SUFFIX,example.com"),
        Some(ParsedExpr::DomainSuffix(d)) if d == "example.com"
    ));
    assert!(matches!(
        parse_classical_rule_line("IP-CIDR,10.0.0.0/8,no-resolve"),
        Some(ParsedExpr::IpCidr {
            no_resolve: true,
            ..
        })
    ));
    assert!(parse_classical_rule_line("RULE-SET,Other").is_none());
    assert!(parse_classical_rule_line("MATCH").is_none());
    assert!(parse_classical_rule_line("FINAL").is_none());
}

#[test]
fn skips_invalid_process_path_and_keeps_valid_paths() {
    let yaml = r#"
rules:
  - PROCESS-PATH,C:\,DIRECT
  - PROCESS-PATH,/,DIRECT
  - PROCESS-PATH,   ,DIRECT
  - PROCESS-PATH,C:,PROXY
  - PROCESS-PATH,C:app.exe,PROXY
  - PROCESS-PATH,relative/app.exe,PROXY
  - PROCESS-PATH,\\?\C:,PROXY
  - PROCESS-PATH,\\server\share,PROXY
  - PROCESS-PATH,C:\Apps\..\Bin\demo.exe,PROXY
  - PROCESS-PATH,\\?\C:\Apps\demo.exe,PROXY
  - PROCESS-PATH,\\server\share\app.exe,PROXY
  - PROCESS-PATH,/usr/bin/app,PROXY
  - AND,((PROCESS-PATH,C:\),(DOMAIN,a.com)),DIRECT
  - AND,((PROCESS-PATH,C:\Apps\demo.exe),(DOMAIN,a.com)),PROXY
"#;

    let parsed = parse_rule_yaml(yaml).unwrap();
    assert_eq!(parsed.rules.len(), 10);
    assert!(matches!(
        &parsed.rules[0].expr,
        ParsedExpr::ProcessPath(p) if p == "C:"
    ));
    assert!(matches!(
        &parsed.rules[1].expr,
        ParsedExpr::ProcessPath(p) if p == "C:app.exe"
    ));
    assert!(matches!(
        &parsed.rules[2].expr,
        ParsedExpr::ProcessPath(p) if p == "relative/app.exe"
    ));
    assert!(matches!(
        &parsed.rules[3].expr,
        ParsedExpr::ProcessPath(p) if p == r"\\?\C:"
    ));
    assert!(matches!(
        &parsed.rules[4].expr,
        ParsedExpr::ProcessPath(p) if p == r"\\server\share"
    ));
    assert!(matches!(
        &parsed.rules[5].expr,
        ParsedExpr::ProcessPath(p) if p == r"C:\Apps\..\Bin\demo.exe"
    ));
    assert!(matches!(
        &parsed.rules[6].expr,
        ParsedExpr::ProcessPath(p) if p == r"\\?\C:\Apps\demo.exe"
    ));
    assert!(matches!(
        &parsed.rules[7].expr,
        ParsedExpr::ProcessPath(p) if p == r"\\server\share\app.exe"
    ));
    assert!(matches!(
        &parsed.rules[8].expr,
        ParsedExpr::ProcessPath(p) if p == "/usr/bin/app"
    ));
    assert!(matches!(&parsed.rules[9].expr, ParsedExpr::And(_)));

    assert!(parse_classical_rule_line("PROCESS-PATH,C:\\").is_none());
    assert!(parse_classical_rule_line("PROCESS-PATH,/").is_none());
    assert!(parse_classical_rule_line("PROCESS-PATH,C:").is_some());
    assert!(parse_classical_rule_line("PROCESS-PATH,C:\\Apps\\demo.exe").is_some());
}

#[test]
fn logic_rules_handle_regex_char_classes_and_escapes() {
    let classical_line = r"AND,((DOMAIN-REGEX,^foo[-(]bar\.example$),(DOMAIN-SUFFIX,example))";
    let parsed_classical = parse_classical_rule_line(classical_line).unwrap();
    assert_eq!(
        parsed_classical,
        ParsedExpr::And(vec![
            ParsedExpr::DomainRegex(r"^foo[-(]bar\.example$".to_owned()),
            ParsedExpr::DomainSuffix("example".to_owned()),
        ])
    );

    let yaml = r#"
rules:
  - 'AND,((DOMAIN-REGEX,^foo[-(]bar\.example$),(DOMAIN-SUFFIX,example)),PROXY'
  - 'OR,((DOMAIN-REGEX,^a\(b\)c[)]d\\e$),(NOT,((DOMAIN-REGEX,^[]()]|[[:alpha:]-(]|[^](]$)))),DIRECT'
  - 'AND,((PROCESS-PATH,C:\Apps\[tool]\demo.exe),(DOMAIN-REGEX,^ok[-(]test$)),PROXY'
"#;
    let parsed = parse_rule_yaml(yaml).unwrap();
    assert_eq!(parsed.rules.len(), 3);
    assert!(matches!(&parsed.rules[0].expr, ParsedExpr::And(_)));
    assert!(matches!(&parsed.rules[1].expr, ParsedExpr::Or(_)));
    assert!(matches!(&parsed.rules[2].expr, ParsedExpr::And(_)));
}

#[test]
fn rejects_empty_rule_yaml_and_accepts_explicit_empty_rules() {
    assert!(parse_rule_yaml("").is_err());
    assert!(parse_rule_yaml("  \n\t ").is_err());

    let empty = parse_rule_yaml("rules: []\n").unwrap();
    assert!(empty.rules.is_empty());
    assert!(empty.providers.is_empty());
}
