use super::*;
use std::process::Command;

fn config() -> LinuxFirewallConfig {
    LinuxFirewallConfig {
        table_name: "table".to_owned(),
        chain_name: "chain".to_owned(),
        comment_prefix: "unit-test".to_owned(),
        allow_interfaces: vec!["lo".to_owned(), "tun0".to_owned()],
        port: 5353,
        v4_target: "192.0.2.1".to_owned(),
        v6_target: "2001:db8::1".to_owned(),
    }
}

#[test]
fn validates_parameterized_interfaces_and_targets() {
    assert!(validate_config(&config()).is_ok());
    for interface in ["tun*", "tun@0"] {
        let mut invalid = config();
        invalid.allow_interfaces = vec![interface.to_owned()];
        assert!(validate_config(&invalid).is_err());
    }
    let mut invalid = config();
    invalid.v4_target = "not-an-address".to_owned();
    assert!(validate_config(&invalid).is_err());
}

#[test]
fn generated_rules_use_configured_names_and_port() {
    let generated = format!("{:?}", ruleset(&config()));
    assert!(generated.contains("table"));
    assert!(generated.contains("chain"));
    assert!(generated.contains("unit-test:"));
    assert!(generated.contains("5353"));
    assert!(generated.contains("192.0.2.1"));
    assert!(generated.contains("2001:db8::1"));
}

#[test]
fn nft_cleanup_failures_preserve_retry_and_close_semantics() {
    assert_eq!(run_fake_nft_child("retry"), 3);
    assert_eq!(run_fake_nft_child("close"), 2);
}

#[test]
fn fake_nft_child() {
    let Ok(mode) = std::env::var("VAGUE_LINUX_FIREWALL_CHILD") else {
        return;
    };
    let mut firewall = LinuxFirewall::install(config()).unwrap();
    match mode.as_str() {
        "retry" => {
            assert!(firewall.cleanup().is_err());
            firewall.cleanup().unwrap();
        }
        "close" => assert!(firewall.close().is_err()),
        _ => panic!("未知子进程测试模式"),
    }
}

fn run_fake_nft_child(mode: &str) -> usize {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "vague_linux_firewall_{}_{}",
        mode,
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let nft = root.join("nft");
    std::fs::write(
        &nft,
        "#!/bin/sh\nwhile IFS= read -r line; do :; done\nif [ -f \"$VAGUE_TEST_NFT_COUNT\" ]; then read count < \"$VAGUE_TEST_NFT_COUNT\"; else count=0; fi\ncount=$((count + 1))\nprintf '%s\\n' \"$count\" > \"$VAGUE_TEST_NFT_COUNT\"\nif [ \"$count\" -eq 2 ]; then exit 1; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
    let count_file = root.join("count");
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("fake_nft_child")
        .arg("--nocapture")
        .env("VAGUE_LINUX_FIREWALL_CHILD", mode)
        .env("VAGUE_TEST_NFT_COUNT", &count_file)
        .env("PATH", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "子进程测试失败：{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let count = std::fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    count
}
