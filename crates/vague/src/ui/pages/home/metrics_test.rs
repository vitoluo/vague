use super::*;

#[test]
fn is_valid_release_url_accepts_only_repo_releases() {
    assert!(is_valid_release_url(
        "https://github.com/vitoluo/vague/releases/tag/v2.1.0"
    ));
    assert!(!is_valid_release_url(
        "https://github.com/vitoluo/vague/releases/"
    ));
    assert!(!is_valid_release_url("https://evil.example/v2.1.0"));
    assert!(!is_valid_release_url(
        "https://github.com/vitoluo/vague/releases/tag/v2.1.0 bad"
    ));
}

#[test]
fn version_update_detects_newer_release_only() {
    let newer = GithubRelease {
        tag_name: "v2.1.0".to_string(),
        html_url: "https://github.com/vitoluo/vague/releases/tag/v2.1.0".to_string(),
    };
    assert!(version_update_from_release(newer, "2.0.0").is_some());

    let older = GithubRelease {
        tag_name: "v1.9.9".to_string(),
        html_url: "https://github.com/vitoluo/vague/releases/tag/v1.9.9".to_string(),
    };
    assert!(version_update_from_release(older, "2.0.0").is_none());

    let invalid_url = GithubRelease {
        tag_name: "v3.0.0".to_string(),
        html_url: "https://example.com/release".to_string(),
    };
    assert!(version_update_from_release(invalid_url, "2.0.0").is_none());
}
