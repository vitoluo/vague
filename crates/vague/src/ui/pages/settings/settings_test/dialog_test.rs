use crate::config::{probe as probe_config, proxy_config};
use crate::desktop::UwpApp;
use crate::ui::pages::settings::dialog::{UwpSaveBegin, begin_uwp_save, finish_uwp_save_state};
use crate::ui::pages::settings::{lock_state, new_state_from};

#[test]
fn finish_uwp_save_checks_uwp_token_and_does_not_stick_busy() {
    let state = new_state_from(
        proxy_config::ProxyConfig::default(),
        probe_config::ProbeConfig::default(),
    );
    {
        let mut view = lock_state(&state);
        view.uwp_apps = vec![UwpApp {
            name: "Demo".to_string(),
            package_family_name: "Demo.Pkg".to_string(),
            enabled: false,
        }];
        view.uwp_draft = vec!["Demo.Pkg".to_string()];
    }
    let UwpSaveBegin::Started((current, _changes, token)) = begin_uwp_save(&state) else {
        panic!("应开始保存");
    };
    assert!(matches!(begin_uwp_save(&state), UwpSaveBegin::Busy));
    let outcome = finish_uwp_save_state(&state, token, current, Ok(()));
    assert!(outcome.is_some());
    assert!(!lock_state(&state).operation_busy);
}

#[test]
fn begin_uwp_save_distinguishes_no_changes_from_busy() {
    let state = new_state_from(
        proxy_config::ProxyConfig::default(),
        probe_config::ProbeConfig::default(),
    );
    assert!(matches!(begin_uwp_save(&state), UwpSaveBegin::NoChanges));
    lock_state(&state).applying_settings = true;
    assert!(matches!(begin_uwp_save(&state), UwpSaveBegin::Busy));
}
