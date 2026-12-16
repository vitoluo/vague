use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use super::ElevationError;

pub(super) fn run_elevated(
    executable: &Path,
    arguments: &[OsString],
    stdin_input: Option<&[u8]>,
) -> Result<(), ElevationError> {
    let mut command = Command::new("/usr/bin/pkexec");
    command
        .arg("--disable-internal-agent")
        .arg(executable)
        .args(arguments)
        .env("LC_ALL", "C")
        .stdin(if stdin_input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ElevationError::PlatformLauncherUnavailable
        } else {
            ElevationError::StartFailed
        }
    })?;

    let write_failed = if let Some(input) = stdin_input {
        match child.stdin.take() {
            Some(mut stdin) => stdin.write_all(input).is_err(),
            None => true,
        }
    } else {
        false
    };
    let output = child
        .wait_with_output()
        .map_err(|_| ElevationError::WaitFailed)?;
    classify_exit(output.status.code(), &output.stderr, write_failed)
}

fn classify_exit(
    exit_code: Option<i32>,
    stderr: &[u8],
    write_failed: bool,
) -> Result<(), ElevationError> {
    match exit_code {
        Some(0) if write_failed => Err(ElevationError::StartFailed),
        Some(0) => Ok(()),
        Some(126) => Err(ElevationError::UserCancelled),
        Some(127) if contains_no_authentication_agent(stderr) => {
            Err(ElevationError::ElevationAgentUnavailable)
        }
        Some(127) => Err(ElevationError::AuthorizationFailed),
        code => Err(ElevationError::TaskFailed(code)),
    }
}

fn contains_no_authentication_agent(stderr: &[u8]) -> bool {
    const DIAGNOSTIC: &[u8] = b"No authentication agent found";
    stderr
        .windows(DIAGNOSTIC.len())
        .any(|window| window == DIAGNOSTIC)
}

#[cfg(test)]
#[path = "linux_test.rs"]
mod tests;
