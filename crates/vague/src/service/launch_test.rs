use super::*;
use vague_ipc::EndpointBasename;
#[cfg(windows)]
use vague_ipc::WindowsUserSid;
use vague_ipc::SessionToken;

fn sample_args() -> NetworkModuleArgs {
    let basename = EndpointBasename::new("ipc_launch_test".to_owned()).unwrap();
    let token = SessionToken::generate().unwrap();
    #[cfg(windows)]
    let args =
        NetworkModuleArgs::new(None, basename, token, Some(WindowsUserSid::new("S-1-5-18".to_owned()).unwrap()))
            .unwrap();
    #[cfg(unix)]
    let args =
        NetworkModuleArgs::new(Some(std::env::temp_dir()), basename, token, None).unwrap();
    args
}

#[test]
fn elevated_start_core_arguments_omit_role_and_gate_linux_token() {
    let args = sample_args();
    let argv = elevated_start_core_arguments(&args).unwrap();
    assert_eq!(argv.first().and_then(|s| s.to_str()), Some("--task"));
    assert_eq!(argv.get(1).and_then(|s| s.to_str()), Some("start-core"));
    assert!(!argv.iter().any(|item| item == "--role"));
    if cfg!(target_os = "linux") {
        assert!(!argv.iter().any(|item| item == "--token"));
    } else {
        assert!(argv.iter().any(|item| item == "--token"));
    }
}

#[test]
fn confirms_no_network_module_classification() {
    assert!(LaunchError::MissingExecutable.confirms_no_network_module());
    assert!(LaunchError::UserCancelled.confirms_no_network_module());
    assert!(!LaunchError::ElevationFailed.confirms_no_network_module());
    assert!(!LaunchError::SpawnFailed.confirms_no_network_module());
}
