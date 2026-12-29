use super::Endpoint;
use crate::NetworkModuleArgs;
#[cfg(all(unix, feature = "server"))]
use crate::IpcError;
#[cfg(unix)]
use interprocess::local_socket::{GenericFilePath, ToFsName};
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(all(unix, feature = "server"))]
#[test]
fn reject_shared_and_missing_runtime_directories() {
    let args = NetworkModuleArgs::for_client().unwrap();
    assert!(super::open_validated_runtime_directory(args.runtime_dir().unwrap()).is_ok());

    assert_eq!(
        super::open_validated_runtime_directory(std::path::Path::new("/tmp")).err(),
        Some(IpcError::UnsafeRuntimeDirectory)
    );

    let missing = std::env::temp_dir().join(format!(
        "vague-endpoint-missing-{}",
        crate::EndpointBasename::generate().unwrap().as_str()
    ));
    assert_eq!(
        super::open_validated_runtime_directory(&missing).err(),
        Some(IpcError::RuntimeDirectoryUnavailable)
    );
}

#[test]
fn endpoint_does_not_include_the_session_token() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let endpoint = Endpoint::from_bootstrap(&args).unwrap();
    assert!(!format!("{:?}", endpoint.name).contains(&args.token().to_argument()));
}

#[cfg(unix)]
#[test]
fn standard_endpoint_path_uses_the_supplied_runtime_directory() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let expected = args.runtime_dir().unwrap().join(args.basename().as_str());
    let endpoint = Endpoint::from_bootstrap(&args).unwrap();

    assert!(PathBuf::from(&expected).is_absolute());
    let expected_name = expected
        .to_fs_name::<GenericFilePath>()
        .expect("运行目录 socket 名称有效");
    assert_eq!(
        format!("{:?}", endpoint.name),
        format!("{:?}", expected_name)
    );
}

#[cfg(all(unix, feature = "server"))]
#[test]
fn unix_server_drop_removes_socket_after_restoring_working_directory() {
    const CHILD: &str = "VAGUE_IPC_SOCKET_CLEANUP_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let args = NetworkModuleArgs::for_client().unwrap();
            let runtime_dir = args.runtime_dir().unwrap();
            let original_directory = std::env::current_dir().unwrap();
            assert_ne!(original_directory, runtime_dir);

            let path = runtime_dir.join(args.basename().as_str());
            let _endpoint = Endpoint::from_bootstrap(&args).unwrap();
            let (listener, cleanup) = super::bind_unix_server(&args).unwrap();

            assert_eq!(std::env::current_dir().unwrap(), original_directory);
            assert!(path.exists());
            drop(listener);
            drop(cleanup);
            assert!(!path.exists());
        });
        return;
    }

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("endpoint::tests::unix_server_drop_removes_socket_after_restoring_working_directory")
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(all(unix, feature = "server"))]
#[test]
fn unix_server_rejects_existing_endpoint_without_changing_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let basename = crate::EndpointBasename::generate().unwrap();
    let runtime_dir =
        std::env::temp_dir().join(format!("vague-endpoint-test-{}", basename.as_str()));
    std::fs::create_dir(&runtime_dir).unwrap();
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let args = NetworkModuleArgs::new(
        Some(runtime_dir.clone()),
        basename.clone(),
        crate::SessionToken::generate().unwrap(),
        None,
    )
    .unwrap();
    let path = runtime_dir.join(basename.as_str());
    let contents = b"existing endpoint data";
    std::fs::write(&path, contents).unwrap();
    let before = std::fs::symlink_metadata(&path).unwrap();

    assert!(super::bind_unix_server(&args).is_err());

    let after = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), contents);
    assert_eq!(after.dev(), before.dev());
    assert_eq!(after.ino(), before.ino());
    assert_eq!(after.mode(), before.mode());
    assert_eq!(after.len(), before.len());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(runtime_dir).unwrap();
}
