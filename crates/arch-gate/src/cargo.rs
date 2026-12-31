//! Cargo subprocess runner, secret redaction, and deterministic file collection utilities.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::GateError;
use crate::metadata::CargoMetadata;

/// Return `true` when `CARGO_NET_OFFLINE` is set to a truthy value (`true`, `1`, `yes`).
#[must_use]
pub fn is_offline_env() -> bool {
    env::var("CARGO_NET_OFFLINE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
}

/// Redact a secret URL (and any embedded userinfo / password credentials) from diagnostic output.
#[must_use]
pub fn redact_secret(text: &str, secret: Option<&str>) -> String {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else {
        return text.to_owned();
    };
    let mut redacted = text.replace(secret, "[REDACTED_SECRET_URL]");
    if let Some(scheme) = secret.find("://")
        && let Some(after) = secret.get(scheme + 3..)
        && let Some(at) = after.find('@')
        && let Some(userinfo) = after.get(..at).filter(|u| !u.is_empty())
    {
        redacted = redacted.replace(userinfo, "[REDACTED_SECRET_CREDS]");
        if let Some((_, pass)) = userinfo.split_once(':').filter(|(_, p)| !p.is_empty()) {
            redacted = redacted.replace(pass, "[REDACTED_SECRET_PASS]");
        }
    }
    redacted
}

fn prepare_cargo_args(args: &[String]) -> Vec<String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Vec::new();
    };
    if matches!(sub, "fmt" | "deny") {
        return args.to_vec();
    }
    let sep = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let prefix = args.get(..sep).unwrap_or_default();
    let mut out = Vec::with_capacity(args.len() + 2);
    out.push(sub.to_owned());
    if !prefix.iter().any(|a| a == "--locked") {
        out.push("--locked".to_owned());
    }
    if is_offline_env() && !prefix.iter().any(|a| a == "--offline") {
        out.push("--offline".to_owned());
    }
    out.extend(args.get(1..).into_iter().flatten().cloned());
    out
}

/// Run a `cargo` command in `root`, injecting `--locked` (and `--offline` when `CARGO_NET_OFFLINE`
/// is truthy) unless running `fmt` or `deny`, and returning captured `stdout`.
pub fn run_cargo_output(
    root: &Path,
    args: &[String],
    secret: Option<&str>,
) -> Result<String, GateError> {
    let final_args = prepare_cargo_args(args);
    let bin = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let command = format!("cargo {}", final_args.join(" "));
    let output = Command::new(bin)
        .current_dir(root)
        .args(&final_args)
        .output()
        .map_err(|err| GateError::Cargo {
            command: command.clone(),
            details: format!("failed to spawn: {err}"),
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() {
        return Ok(stdout.into_owned());
    }
    let diag_out = redact_secret(stdout.trim(), secret);
    let diag_err = redact_secret(String::from_utf8_lossy(&output.stderr).trim(), secret);
    let mut details = format!("exit status {}", output.status);
    for (label, text) in [("stdout", diag_out), ("stderr", diag_err)] {
        if !text.is_empty() {
            details.push_str(&format!("\n--- {label} ---\n{text}"));
        }
    }
    Err(GateError::Cargo { command, details })
}

/// Load workspace metadata via `cargo metadata --no-deps --format-version 1`.
pub fn load_workspace_metadata(root: &Path) -> Result<CargoMetadata, GateError> {
    let args = [
        "metadata".to_owned(),
        "--no-deps".to_owned(),
        "--format-version".to_owned(),
        "1".to_owned(),
    ];
    let raw = run_cargo_output(root, &args, None)?;
    serde_json::from_str(&raw).map_err(|err| GateError::parse("cargo metadata", err))
}

/// Recursively collect files with extension `ext` under `dir` in sorted path order.
pub fn collect_files_with_ext(
    dir: &Path,
    ext: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), GateError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| GateError::io(dir, err))?
        .map(|entry| {
            entry
                .map(|de| de.path())
                .map_err(|err| GateError::io(dir, err))
        })
        .collect::<Result<_, _>>()?;
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(())
}
