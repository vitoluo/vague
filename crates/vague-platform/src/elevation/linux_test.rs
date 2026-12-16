use super::super::ElevationError;
use super::classify_exit;

#[test]
fn pkexec_exit_classification_preserves_platform_errors() {
    assert_eq!(classify_exit(Some(0), b"", false), Ok(()));
    assert_eq!(
        classify_exit(Some(126), b"", true),
        Err(ElevationError::UserCancelled)
    );
    assert_eq!(
        classify_exit(
            Some(127),
            b"Error executing command: No authentication agent found\n",
            true
        ),
        Err(ElevationError::ElevationAgentUnavailable)
    );
    assert_eq!(
        classify_exit(Some(9), b"", false),
        Err(ElevationError::TaskFailed(Some(9)))
    );
    assert_eq!(
        classify_exit(Some(1), b"", false),
        Err(ElevationError::TaskFailed(Some(1)))
    );
    assert_eq!(
        classify_exit(None, b"", false),
        Err(ElevationError::TaskFailed(None))
    );
    assert_eq!(
        classify_exit(Some(127), b"", false),
        Err(ElevationError::AuthorizationFailed)
    );
    assert_eq!(
        classify_exit(
            Some(127),
            b"Error executing command: No authentication agent found\n",
            false
        ),
        Err(ElevationError::ElevationAgentUnavailable)
    );
    assert_eq!(
        classify_exit(Some(127), b"Authorization denied: secret-token", false),
        Err(ElevationError::AuthorizationFailed)
    );
    assert_eq!(
        classify_exit(Some(0), b"", true),
        Err(ElevationError::StartFailed)
    );
    let error = classify_exit(Some(127), b"Authorization denied: secret-token", false).unwrap_err();
    assert_eq!(error.to_string(), "管理员授权失败");
    assert!(!error.to_string().contains("Authorization denied"));
    assert!(!error.to_string().contains("secret-token"));
}
