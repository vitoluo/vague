use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

use super::ElevationError;

pub(super) fn run_elevated(
    executable: &Path,
    arguments: &[OsString],
) -> Result<(), ElevationError> {
    let script = build_elevation_script(executable, arguments)?;
    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ElevationError::PlatformLauncherUnavailable
            } else {
                ElevationError::StartFailed
            }
        })?;

    if !output.status.success() {
        return Err(ElevationError::StartFailed);
    }
    classify_result(&output.stdout)
}

fn classify_result(output: &[u8]) -> Result<(), ElevationError> {
    let output = std::str::from_utf8(output).map_err(|_| ElevationError::WaitFailed)?;
    let result = output.trim_end_matches(['\r', '\n']);
    match result {
        "completed" => Ok(()),
        "cancelled" => Err(ElevationError::UserCancelled),
        "authorization-failed" => Err(ElevationError::AuthorizationFailed),
        "start-failed" => Err(ElevationError::StartFailed),
        other => {
            let Some(code) = other.strip_prefix("task-failed:") else {
                return Err(ElevationError::WaitFailed);
            };
            match code.parse::<i32>() {
                Ok(code @ 1..=255) => Err(ElevationError::TaskFailed(Some(code))),
                Ok(_) => Err(ElevationError::StartFailed),
                Err(_) => Err(ElevationError::WaitFailed),
            }
        }
    }
}

fn build_elevation_script(
    executable: &Path,
    arguments: &[OsString],
) -> Result<String, ElevationError> {
    let executable = executable.to_str().ok_or(ElevationError::InvalidArgument)?;
    let mut shell_arguments = vec![shell_quote(executable)];
    for argument in arguments {
        let value = argument.to_str().ok_or(ElevationError::InvalidArgument)?;
        shell_arguments.push(shell_quote(value));
    }
    let shell_command = format!("exec {}", shell_arguments.join(" "));
    let command_literal = applescript_string_literal(&shell_command);
    Ok(format!(
        "try\n    do shell script ({command_literal}) with administrator privileges\n    return \"completed\"\non error errorMessage number errorNumber\n    if errorNumber is -128 then return \"cancelled\"\n    if errorNumber is -60006 then return \"cancelled\"\n    if errorNumber < 0 then return \"authorization-failed\"\n    if errorNumber > 0 and errorNumber < 256 then return \"task-failed:\" & (errorNumber as text)\n    return \"start-failed\"\nend try"
    ))
}

fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

fn applescript_string_literal(value: &str) -> String {
    let mut literal = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => literal.push_str("\\\\"),
            '"' => literal.push_str("\\\""),
            '\n' => literal.push_str("\" & (ASCII character 10) & \""),
            '\r' => literal.push_str("\" & (ASCII character 13) & \""),
            _ => literal.push(character),
        }
    }
    literal.push('"');
    literal
}

#[cfg(test)]
#[path = "macos_test.rs"]
mod tests;
