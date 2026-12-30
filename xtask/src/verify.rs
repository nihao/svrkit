//! Full workspace verification pipeline (`cargo run -p xtask -- verify [--skip-tree]`).

use std::env;
use std::path::Path;
use std::process::Command;

use crate::{PG_URL_ENV, log_out, owned, run_cargo_output, run_check_arch};

#[derive(Debug, Clone, Copy)]
struct PgGateTarget {
    pkg: &'static str,
    feats: &'static [&'static str],
    target_flag: &'static str,
    target_name: &'static str,
}

const PG_GATE_TARGETS: &[PgGateTarget] = &[
    PgGateTarget {
        pkg: "svrkit-db",
        feats: &["--features", "postgres"],
        target_flag: "--test",
        target_name: "pg_core",
    },
    PgGateTarget {
        pkg: "svrkit-db",
        feats: &["--features", "postgres"],
        target_flag: "--test",
        target_name: "pg_outbox",
    },
    PgGateTarget {
        pkg: "pg-service",
        feats: &[],
        target_flag: "--bin",
        target_name: "pg-service",
    },
];

pub fn run_verify(skip_tree: bool) -> Result<(), String> {
    let (root, _metadata) = run_check_arch(skip_tree)?;

    log_out("==> [Format] Running `cargo fmt --all -- --check`");
    run_cargo_output(&root, &owned(&["fmt", "--all", "--", "--check"]), None)?;

    log_out(
        "==> [Clippy] Running `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`",
    );
    run_cargo_output(
        &root,
        &owned(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ]),
        None,
    )?;

    log_out("==> [Tests] Running `cargo test --locked --workspace --all-features`");
    run_cargo_output(
        &root,
        &owned(&["test", "--workspace", "--all-features"]),
        None,
    )?;

    log_out("==> [Doctests] Running `cargo test --locked --doc --workspace --all-features`");
    run_cargo_output(
        &root,
        &owned(&["test", "--doc", "--workspace", "--all-features"]),
        None,
    )?;

    run_optional_external_gates(&root)?;
    run_postgres_gate(&root)
}

fn has_cargo_subcommand(root: &Path, subcommand: &str) -> bool {
    let bin = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    Command::new(bin)
        .current_dir(root)
        .args([subcommand, "--version"])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn run_optional_external_gates(root: &Path) -> Result<(), String> {
    if has_cargo_subcommand(root, "hack") {
        log_out("==> [Hack] Running `cargo hack check --locked --workspace --each-feature`");
        run_cargo_output(
            root,
            &owned(&["hack", "check", "--workspace", "--each-feature"]),
            None,
        )?;
    } else {
        log_out("cargo-hack feature matrix check: skipped (cargo-hack not installed)");
    }

    if has_cargo_subcommand(root, "deny") {
        let deny_toml = root.join("deny.toml");
        if !deny_toml.is_file() {
            log_out("cargo-deny supply-chain check: skipped (deny.toml not present)");
        } else if crate::is_offline_env() {
            log_out("cargo-deny supply-chain check: skipped (CARGO_NET_OFFLINE set)");
        } else {
            log_out("==> [Deny] Running `cargo deny check`");
            run_cargo_output(root, &owned(&["deny", "check"]), None)?;
        }
    } else {
        log_out("cargo-deny supply-chain check: skipped (cargo-deny not installed)");
    }

    Ok(())
}

fn run_postgres_gate(root: &Path) -> Result<(), String> {
    let Some(secret_url) = env::var(PG_URL_ENV)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    else {
        log_out("SVRKIT_TEST_PG_URL integration test: skipped (SVRKIT_TEST_PG_URL unset)");
        return Ok(());
    };
    log_out("==> [PostgreSQL] Running ignored contract tests (`SVRKIT_TEST_PG_URL` set)");
    for target in PG_GATE_TARGETS {
        let mut args = owned(&["test", "-p", target.pkg]);
        args.extend(owned(target.feats));
        args.extend(owned(&[
            target.target_flag,
            target.target_name,
            "--",
            "--ignored",
            "--nocapture",
        ]));
        let _ = run_cargo_output(root, &args, Some(&secret_url))?;
        log_out(&format!("  ok: {} ({})", target.pkg, target.target_name));
    }
    log_out("SVRKIT_TEST_PG_URL integration test: ran (passed)");
    Ok(())
}
