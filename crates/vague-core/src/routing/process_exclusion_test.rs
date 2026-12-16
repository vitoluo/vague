use super::*;

#[test]
fn tcp_acceptance_endpoints_map_peer_to_source_and_local_to_destination() {
    let peer = "192.0.2.10:41234".parse().unwrap();
    let local = "198.51.100.8:443".parse().unwrap();
    let endpoints = FlowEndpoints::from_tcp(peer, local);

    assert_eq!(endpoints.protocol, FlowProtocol::Tcp);
    assert_eq!(endpoints.source, peer);
    assert_eq!(endpoints.destination, local);
}

#[test]
fn udp_endpoints_keep_the_original_target() {
    let source = "192.0.2.10:5353".parse().unwrap();
    let destination = "203.0.113.53:53".parse().unwrap();
    let endpoints = FlowEndpoints::from_udp(source, destination);

    assert_eq!(endpoints.protocol, FlowProtocol::Udp);
    assert_eq!(endpoints.source, source);
    assert_eq!(endpoints.destination, destination);
}

#[test]
fn canonicalizes_ipv4_mapped_ipv6_loopback_endpoints() {
    let mapped_peer = "[::ffff:127.0.0.1]:54321".parse().unwrap();
    let mapped_local = "[::ffff:127.0.0.1]:7890".parse().unwrap();
    let canonical = FlowEndpoints::from_tcp(mapped_peer, mapped_local).canonicalized();

    assert_eq!(canonical.source, "127.0.0.1:54321".parse().unwrap());
    assert_eq!(canonical.destination, "127.0.0.1:7890".parse().unwrap());

    let native_v6 = "[fe80::1%7]:443".parse().unwrap();
    let preserved = FlowEndpoints::from_tcp(native_v6, native_v6).canonicalized();
    assert_eq!(preserved.source, native_v6);
    assert_eq!(preserved.destination, native_v6);
}

#[test]
fn matches_file_names_with_unicode_case_folding() {
    let rules = ExclusionRules::from_items(&["Chrome.EXE".to_owned(), "ÄPP.EXE".to_owned()], &[]);

    assert!(rules.contains_name("chrome.exe"));
    assert!(rules.contains_name("äpp.exe"));
    assert!(!rules.contains_name("chrome.exe.old"));
    assert!(!rules.contains_name("other-chrome.exe"));
}

#[test]
fn user_and_default_paths_share_full_path_matching() {
    let (user_path, default_path, user_match, default_match, other_path, prefix_path) =
        sample_paths();
    let user_items = vec![user_path];
    let defaults = vec![default_path];
    let rules = ExclusionRules::from_items(&user_items, &defaults);

    assert!(rules.matches_path(Some(Path::new(&user_match))));
    assert!(rules.matches_path(Some(Path::new(&default_match))));
    #[cfg(unix)]
    assert!(rules.matches_path(Some(Path::new("/opt/apps/./cache/../client.exe"))));
    #[cfg(windows)]
    assert!(rules.matches_path(Some(Path::new(r"c:/opt/apps/./cache/../client.exe"))));
    assert!(!rules.matches_path(Some(Path::new(&other_path))));
    assert!(!rules.matches_path(Some(Path::new(&prefix_path))));
}

#[test]
fn accepts_only_absolute_paths_or_single_file_names() {
    let rules = ExclusionRules::from_items(
        &[
            "app.exe".to_owned(),
            "relative/path.exe".to_owned(),
            "../parent.exe".to_owned(),
        ],
        &[],
    );

    assert!(rules.contains_name("APP.EXE"));
    assert!(!rules.matches_path(Some(Path::new("/opt/relative/path.exe"))));
    assert!(!rules.matches_path(Some(Path::new("/opt/parent.exe"))));
}

#[cfg(windows)]
#[test]
fn windows_paths_match_with_either_separator() {
    let rules = ExclusionRules::from_items(&[r"C:\Apps\Client.EXE".to_owned()], &[]);

    assert!(rules.matches_path(Some(Path::new("c:/apps/client.exe"))));
    assert!(rules.matches_path(Some(Path::new(r"C:\Apps\Client.EXE"))));
    assert!(rules.matches_path(Some(Path::new(r"\\?\C:\Apps\Client.EXE"))));
    assert!(!rules.matches_path(Some(Path::new(r"C:\Other\Client.EXE"))));
}

#[cfg(windows)]
#[test]
fn windows_extended_unc_paths_match_standard_unc_paths() {
    assert_eq!(
        normalize_path(r"\\?\UNC\server\share\Apps\Client.EXE"),
        "//server/share/Apps/Client.EXE"
    );
    assert_eq!(
        normalize_path(r"\\server\share\Apps\Client.EXE"),
        "//server/share/Apps/Client.EXE"
    );
}

#[cfg(windows)]
#[test]
fn windows_normalize_path_handles_short_and_non_ascii_paths_without_panicking() {
    assert_eq!(normalize_path("C:"), "C:/");
    assert_eq!(normalize_path(r"C:\"), "C:/");
    assert_eq!(normalize_path("C:中文"), "C:/中文");
    assert_eq!(normalize_path(r"\\?\C:"), "C:/");
    assert_eq!(normalize_path("中:a"), "/中:a");
    assert_eq!(normalize_path(""), "");
}

#[cfg(unix)]
#[test]
fn non_unicode_actual_paths_do_not_match() {
    use std::os::unix::ffi::OsStringExt;

    let rules = ExclusionRules::from_items(&["/opt/Apps/Client.EXE".to_owned()], &[]);
    let actual = PathBuf::from(std::ffi::OsString::from_vec(
        b"/opt/Apps/Client\xff.EXE".to_vec(),
    ));

    assert!(!rules.matches_path(Some(&actual)));
}

#[cfg(unix)]
#[test]
fn unix_backslash_remains_part_of_the_path_name() {
    let rules = ExclusionRules::from_items(&["/opt/apps\\client.exe".to_owned()], &[]);

    assert!(rules.matches_path(Some(Path::new("/opt/apps\\client.exe"))));
    assert!(!rules.matches_path(Some(Path::new("/opt/apps/client.exe"))));
}

#[test]
fn replacing_snapshot_changes_default_path_match() {
    let (old_path, new_path) = snapshot_paths();
    let first = ExclusionRules::from_items(&[], &[PathBuf::from(&old_path)]);
    let second = ExclusionRules::from_items(&[], &[PathBuf::from(&new_path)]);

    assert!(first.matches_path(Some(Path::new(&old_path))));
    assert!(!second.matches_path(Some(Path::new(&old_path))));
    assert!(second.matches_path(Some(Path::new(&new_path))));
}

#[test]
fn runtime_paths_include_clash_and_helper_executables_without_ui_app() {
    #[cfg(unix)]
    let clash = PathBuf::from("/opt/vague/clash/clash");
    #[cfg(windows)]
    let clash = PathBuf::from(r"C:\Clash\clash\clash.exe");

    let rules = ExclusionRules::from_clash_and_self(&[], &clash).unwrap();

    #[cfg(unix)]
    let (application_match, clash_match) = (
        PathBuf::from("/OPT/VAGUE/VAGUE"),
        PathBuf::from("/OPT/VAGUE/CLASH/CLASH"),
    );
    #[cfg(windows)]
    let (application_match, clash_match) = (
        PathBuf::from(r"c:\vague\VAGUE.EXE"),
        PathBuf::from(r"c:\clash\clash\CLASH.EXE"),
    );
    assert!(!rules.matches_path(Some(&application_match)));
    assert!(rules.matches_path(Some(&clash_match)));

    let helper = std::env::current_exe().unwrap();
    assert!(rules.matches_path(Some(&helper)));
}

#[test]
fn relative_default_path_is_ignored() {
    let rules = ExclusionRules::from_items(&[], &[PathBuf::from("relative/core")]);

    assert!(rules.is_empty());
}

#[cfg(unix)]
fn sample_paths() -> (String, PathBuf, String, String, String, String) {
    (
        "/opt/Apps/Client.EXE".to_owned(),
        PathBuf::from("/usr/lib/Clash/Core.EXE"),
        "/opt/apps/client.exe".to_owned(),
        "/usr/lib/clash/core.exe".to_owned(),
        "/opt/Other/Client.EXE".to_owned(),
        "/opt/Apps/Client.EXE.bak".to_owned(),
    )
}

#[cfg(windows)]
fn sample_paths() -> (String, PathBuf, String, String, String, String) {
    (
        r"C:\opt\Apps\Client.EXE".to_owned(),
        PathBuf::from(r"C:\usr\lib\Clash\Core.EXE"),
        "c:/opt/apps/client.exe".to_owned(),
        "c:/usr/lib/clash/core.exe".to_owned(),
        r"C:\opt\Other\Client.EXE".to_owned(),
        r"C:\opt\Apps\Client.EXE.bak".to_owned(),
    )
}

#[cfg(unix)]
fn snapshot_paths() -> (String, String) {
    ("/opt/old/core".to_owned(), "/opt/new/core".to_owned())
}

#[cfg(windows)]
fn snapshot_paths() -> (String, String) {
    (r"C:\opt\old\core".to_owned(), r"C:\opt\new\core".to_owned())
}
