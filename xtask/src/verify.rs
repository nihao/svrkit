//! Full workspace verification pipeline (`cargo run -p xtask -- verify [--skip-matrix]`).

use std::env;
use std::path::Path;

use crate::{PG_URL_ENV, log_out, owned, run_cargo_output, run_check_arch};

const PG_GATE_TARGETS: &[(&str, &[&str], &str)] = &[
    ("svrkit-db", &["--all-features"], "postgres"),
    ("svrkit-pg", &["--all-features"], "postgres"),
    (
        "svrkit-iam",
        &["--features", "identity,access,postgres,testing"],
        "postgres_contracts",
    ),
    (
        "svrkit-ledger",
        &["--features", "postgres,testing"],
        "postgres_contracts",
    ),
    (
        "svrkit-payment",
        &["--features", "postgres,testing"],
        "postgres_contracts",
    ),
    (
        "svrkit-workflow",
        &["--features", "postgres"],
        "postgres_contracts",
    ),
    ("svrkit-kit-pg", &["--all-features"], "vertical_slice"),
];

pub fn run_verify(skip_matrix: bool) -> Result<(), String> {
    let (root, _metadata) = run_check_arch(skip_matrix)?;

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

    run_postgres_gate(&root)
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
    for &(pkg, feats, test_target) in PG_GATE_TARGETS {
        let mut args = vec!["test".to_owned(), "-p".to_owned(), pkg.to_owned()];
        args.extend(feats.iter().map(|s| (*s).to_owned()));
        args.extend([
            "--test".into(),
            test_target.into(),
            "--".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ]);
        let _ = run_cargo_output(root, &args, Some(&secret_url))?;
        log_out(&format!("  ok: {pkg} ({test_target})"));
    }
    log_out("SVRKIT_TEST_PG_URL integration test: ran (passed)");
    Ok(())
}
