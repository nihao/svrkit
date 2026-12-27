#![forbid(unsafe_code)]
//! Workspace architecture gate and verification runner (`cargo run -p xtask -- check-arch|verify`).

mod arch;
mod ast;
mod verify;

use std::env;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

pub const PG_URL_ENV: &str = "SVRKIT_TEST_PG_URL";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check-arch") if args.len() == 1 => match run_check_arch(false) {
            Ok(_) => {
                log_out("xtask check-arch: ALL ARCHITECTURE GATES PASSED");
                ExitCode::SUCCESS
            }
            Err(err) => {
                log_err(&format!("xtask check-arch FAILED: {err}"));
                ExitCode::FAILURE
            }
        },
        Some("verify") => {
            let mut skip_matrix = false;
            for flag in args.iter().skip(1) {
                if flag == "--skip-matrix" {
                    skip_matrix = true;
                } else {
                    log_err(&format!(
                        "usage: cargo run -p xtask -- verify [--skip-matrix] (unknown {flag:?})"
                    ));
                    return ExitCode::FAILURE;
                }
            }
            match verify::run_verify(skip_matrix) {
                Ok(()) => {
                    log_out("xtask verify: ALL GATES PASSED");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    log_err(&format!("xtask verify FAILED: {err}"));
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            log_err("usage: cargo run -p xtask -- <check-arch | verify [--skip-matrix]>");
            ExitCode::FAILURE
        }
    }
}

pub fn run_check_arch(skip_tree: bool) -> Result<(PathBuf, arch::CargoMetadata), String> {
    let root = workspace_root()?;
    log_out("==> [R1-R7] Auditing role DAG, workspace dependencies, and README version");
    let raw = run_cargo_output(
        &root,
        &owned(&["metadata", "--no-deps", "--format-version", "1"]),
        None,
    )?;
    let metadata: arch::CargoMetadata =
        serde_json::from_str(&raw).map_err(|err| format!("parse cargo metadata: {err}"))?;
    arch::verify_roles_and_dag(&metadata)?;
    arch::verify_workspace_deps_centralized(&root, &metadata)?;
    arch::verify_readme_version(&root)?;

    log_out(
        "==> [AST] Auditing SK-AR-02 purity, protocol/DB isolation, PG hygiene, SK-AR-07, and <=1100 SLOC",
    );
    ast::audit_workspace_sources(&root, &metadata)?;

    log_out("==> [Docs] Auditing Markdown relative link integrity");
    arch::verify_markdown_links(&root)?;

    if !skip_tree {
        log_out("==> [SK-AR-02] Auditing cargo tree dependency isolation");
        arch::verify_cargo_tree_isolation(&root, &metadata)?;
    }
    Ok((root, metadata))
}

pub fn workspace_root() -> Result<PathBuf, String> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "xtask manifest has no workspace parent directory".to_owned())
}

pub fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}

pub fn log_out(msg: &str) {
    let _ = writeln!(io::stdout(), "{msg}");
}

pub fn log_err(msg: &str) {
    let _ = writeln!(io::stderr(), "{msg}");
}

fn is_offline_env() -> bool {
    env::var("CARGO_NET_OFFLINE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
}

fn prepare_cargo_args(args: &[String]) -> Vec<String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Vec::new();
    };
    if sub == "fmt" {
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
    if let Some(rest) = args.get(1..) {
        out.extend(rest.iter().cloned());
    }
    out
}

pub fn redact_secret(text: &str, secret: Option<&str>) -> String {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else {
        return text.to_owned();
    };
    let mut redacted = text.replace(secret, "[REDACTED_PG_URL]");
    if let Some(scheme) = secret.find("://")
        && let Some(after) = secret.get(scheme + 3..)
        && let Some(at) = after.find('@')
        && let Some(userinfo) = after.get(..at)
        && !userinfo.is_empty()
    {
        redacted = redacted.replace(userinfo, "[REDACTED_PG_CREDS]");
        if let Some((_, pass)) = userinfo.split_once(':')
            && !pass.is_empty()
        {
            redacted = redacted.replace(pass, "[REDACTED_PG_PASS]");
        }
    }
    redacted
}

pub fn run_cargo_output(
    root: &Path,
    args: &[String],
    secret: Option<&str>,
) -> Result<String, String> {
    let final_args = prepare_cargo_args(args);
    let bin = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(bin)
        .current_dir(root)
        .args(&final_args)
        .output()
        .map_err(|err| format!("failed to spawn `cargo {}`: {err}", final_args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let diag_out = redact_secret(stdout.trim(), secret);
        let diag_err = redact_secret(stderr.trim(), secret);
        let mut msg = format!(
            "`cargo {}` failed ({})",
            final_args.join(" "),
            output.status
        );
        if !diag_out.is_empty() {
            msg.push_str("\n--- stdout ---\n");
            msg.push_str(&diag_out);
        }
        if !diag_err.is_empty() {
            msg.push_str("\n--- stderr ---\n");
            msg.push_str(&diag_err);
        }
        return Err(msg);
    }
    Ok(stdout.into_owned())
}
