use super::*;

fn github_release(tag_name: &str, html_url: &str) -> GithubRelease {
    GithubRelease {
        tag_name: tag_name.to_string(),
        html_url: html_url.to_string(),
    }
}

#[test]
fn deserializes_minimal_github_release_response() {
    let release: GithubRelease = serde_json::from_str(
        r#"{
            "tag_name": "v1.2.3",
            "html_url": "https://github.com/vitoluo/vague/releases/v1.2.3",
            "name": "ignored"
        }"#,
    )
    .expect("GitHub Release 响应应可解析");
    assert_eq!(release.tag_name, "v1.2.3");
    assert_eq!(
        release.html_url,
        "https://github.com/vitoluo/vague/releases/v1.2.3"
    );
}

#[test]
fn parses_compares_and_validates_release_versions_and_links() {
    assert_eq!(
        parse_release_version("1.2.3"),
        Some(ReleaseVersion {
            major: 1,
            minor: 2,
            patch: 3,
        })
    );
    assert_eq!(
        parse_release_version("v1.2.3"),
        parse_release_version("V1.2.3")
    );
    assert_eq!(
        parse_release_version(" v1.2.3 "),
        parse_release_version("1.2.3")
    );
    assert!(parse_release_version("1.10.0") > parse_release_version("1.9.0"));
    assert!(parse_release_version("2.0.0") > parse_release_version("1.99.99"));
    for invalid in ["", "1.2", "1.2.3.4", "1.x.3", "v1.2.3-beta", "1.2.-3"] {
        assert_eq!(
            parse_release_version(invalid),
            None,
            "版本应无效：{invalid}"
        );
    }

    assert!(is_valid_release_url(
        "https://github.com/vitoluo/vague/releases/v1.2.3"
    ));
    assert!(!is_valid_release_url(GITHUB_RELEASE_URL_PREFIX));
    assert!(!is_valid_release_url(
        "https://github.com/other/repo/releases/v1.2.3"
    ));
    assert!(!is_valid_release_url(
        "https://github.com/vitoluo/vague/releases-other/v1.2.3"
    ));

    assert_eq!(
        version_update_from_release(
            github_release(
                " v1.10.0 ",
                " https://github.com/vitoluo/vague/releases/v1.10.0 ",
            ),
            "1.9.0",
        ),
        Some(VersionUpdate {
            new_version: "v1.10.0".to_string(),
            release_url: "https://github.com/vitoluo/vague/releases/v1.10.0".to_string(),
        })
    );
    assert_eq!(
        version_update_from_release(
            github_release("v1.9.0", "https://github.com/vitoluo/vague/releases/v1.9.0"),
            "1.9.0"
        ),
        None
    );
    assert_eq!(
        version_update_from_release(
            github_release("v1.8.0", "https://github.com/vitoluo/vague/releases/v1.8.0"),
            "1.9.0"
        ),
        None
    );
    assert_eq!(
        version_update_from_release(
            github_release("v1.10.0", "https://example.com/v1.10.0"),
            "1.9.0"
        ),
        None
    );
}

#[test]
fn metrics_sampler_coalesces_pending_requests() {
    let sampler = HomeMetricsSampler::new();
    assert!(sampler.try_begin());
    assert!(!sampler.try_begin());
    sampler.finish();
    assert!(sampler.try_begin());
    sampler.finish();
}

#[test]
fn client_memory_sums_vague_and_helper_rss() {
    assert_eq!(total_client_memory_bytes(30 * 1024 * 1024, 0), 30 * 1024 * 1024);
    assert_eq!(
        fmt_mb(total_client_memory_bytes(30 * 1024 * 1024, 20 * 1024 * 1024)),
        "50 MB"
    );
    assert_eq!(total_client_memory_bytes(u64::MAX, 1024), u64::MAX);
}
