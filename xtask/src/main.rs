#![forbid(unsafe_code)]
//! Workspace verification runner (`cargo run -p xtask -- verify`) enforcing `SK-AR-01`,
//! `SK-AR-02`, core protocol-purity, DB HTTP-isolation, root prelude symbol budget, `SK-AR-07`,
//! dependency isolation, full 0.3 feature/contract/example verification, and explicit
//! `SVRKIT_TEST_PG_URL` PostgreSQL integration status reporting.

mod audit;
mod dag;
mod ergonomics;
mod matrix;
mod roles;
mod sloc;

use std::env;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::dag::{CargoMetadata, REQUIRED_EXAMPLES};
use crate::matrix::{FeatureRun, MIN_DOCTEST_COUNT, MIN_PG_IGNORED_TESTS};

const PG_URL_ENV: &str = "SVRKIT_TEST_PG_URL";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check-arch") => {
            if args.len() > 1 {
                log_stderr(&format!(
                    "usage: cargo run -p xtask -- check-arch (unexpected args: {:?})",
                    args.get(1..).unwrap_or_default()
                ));
                return ExitCode::FAILURE;
            }
            match run_check_arch() {
                Ok(_) => {
                    log_stdout("xtask check-arch: ALL STATIC ARCHITECTURE GATES PASSED");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    log_stderr(&format!("xtask check-arch FAILED: {err}"));
                    ExitCode::FAILURE
                }
            }
        }
        Some("verify") => {
            let mut skip_matrix = false;
            for flag in args.iter().skip(1) {
                match flag.as_str() {
                    "--skip-matrix" => skip_matrix = true,
                    other => {
                        log_stderr(&format!(
                            "usage: cargo run -p xtask -- verify [--skip-matrix] (unknown arg {other:?})"
                        ));
                        return ExitCode::FAILURE;
                    }
                }
            }
            match run_verify(skip_matrix) {
                Ok(()) => {
                    log_stdout("xtask verify: ALL CHECKS PASSED");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    log_stderr(&format!("xtask verify FAILED: {err}"));
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            log_stderr(&format!(
                "usage: cargo run -p xtask -- <check-arch | verify [--skip-matrix]> (got {other:?})"
            ));
            ExitCode::FAILURE
        }
    }
}

fn log_stdout(msg: &str) {
    let _ = writeln!(io::stdout(), "{msg}");
}

fn log_stderr(msg: &str) {
    let _ = writeln!(io::stderr(), "{msg}");
}

fn workspace_root() -> Result<PathBuf, String> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to locate workspace root from CARGO_MANIFEST_DIR".to_owned())
}

fn cargo_bin() -> String {
    env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

fn owned_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|&s| s.to_owned()).collect()
}

fn format_suite_counts(counts: &[(&str, usize)]) -> String {
    counts
        .iter()
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret.filter(|s| !s.is_empty()) {
        Some(val) => text.replace(val, "[REDACTED_SVRKIT_TEST_PG_URL]"),
        None => text.to_owned(),
    }
}

struct CargoOutput {
    stdout: String,
    stderr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PgGateTarget {
    package: &'static str,
    all_features: bool,
    features: Option<&'static str>,
    test_target: &'static str,
    min_passed: usize,
}

impl PgGateTarget {
    fn label(self) -> String {
        match (self.all_features, self.features) {
            (true, _) => format!(
                "{} --all-features --test {} --ignored",
                self.package, self.test_target
            ),
            (false, Some(f)) => format!(
                "{} --features {f} --test {} --ignored",
                self.package, self.test_target
            ),
            (false, None) => format!("{} --test {} --ignored", self.package, self.test_target),
        }
    }

    fn cargo_args(self) -> Vec<String> {
        let mut args = vec!["test".to_owned(), "-p".to_owned(), self.package.to_owned()];
        if self.all_features {
            args.push("--all-features".to_owned());
        } else if let Some(features) = self.features {
            args.push("--features".to_owned());
            args.push(features.to_owned());
        }
        args.extend(
            ["--test", self.test_target, "--", "--ignored"]
                .into_iter()
                .map(str::to_owned),
        );
        args
    }
}

const PG_GATE_TARGETS: &[PgGateTarget] = &[
    PgGateTarget {
        package: "svrkit-db",
        all_features: true,
        features: None,
        test_target: "postgres",
        min_passed: MIN_PG_IGNORED_TESTS,
    },
    PgGateTarget {
        package: "svrkit-iam",
        all_features: false,
        features: Some("identity,access,postgres,testing"),
        test_target: "postgres_contracts",
        min_passed: 1,
    },
    PgGateTarget {
        package: "svrkit-ledger",
        all_features: false,
        features: Some("postgres,testing"),
        test_target: "postgres_contracts",
        min_passed: 2,
    },
    PgGateTarget {
        package: "svrkit-payment",
        all_features: false,
        features: Some("postgres,testing"),
        test_target: "postgres_contracts",
        min_passed: 2,
    },
    PgGateTarget {
        package: "svrkit-workflow",
        all_features: false,
        features: Some("postgres,testing"),
        test_target: "postgres_contracts",
        min_passed: 1,
    },
];

/// Injects `--locked` right after the cargo subcommand for every Cargo command that accepts it
/// (`cargo fmt` forwards flags to `rustfmt` and does not accept `--locked`).
fn inject_locked_arg(args: &[String]) -> Vec<String> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Vec::new();
    };
    if subcommand == "fmt" {
        return args.to_vec();
    }
    let before_sep_end = args.iter().position(|a| a == "--").unwrap_or(args.len());
    if args
        .get(..before_sep_end)
        .is_some_and(|prefix| prefix.iter().any(|a| a == "--locked"))
    {
        return args.to_vec();
    }
    let mut out = Vec::with_capacity(args.len() + 1);
    out.push(subcommand.to_owned());
    out.push("--locked".to_owned());
    if let Some(rest) = args.get(1..) {
        out.extend(rest.iter().cloned());
    }
    out
}

fn run_cargo_output(root: &Path, args: &[String]) -> Result<String, String> {
    run_cargo_output_full(root, args, None).map(|out| out.stdout)
}

fn run_cargo_output_redacted(
    root: &Path,
    args: &[String],
    secret: Option<&str>,
) -> Result<String, String> {
    run_cargo_output_full(root, args, secret).map(|out| out.stdout)
}

fn run_cargo_output_full(
    root: &Path,
    args: &[String],
    secret: Option<&str>,
) -> Result<CargoOutput, String> {
    let locked_args = inject_locked_arg(args);
    let output = Command::new(cargo_bin())
        .current_dir(root)
        .args(&locked_args)
        .output()
        .map_err(|err| format!("failed to spawn `cargo {}`: {err}", locked_args.join(" ")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let diag_out = redact_secret(stdout.trim(), secret);
        let diag_err = redact_secret(stderr.trim(), secret);
        let mut msg = format!(
            "`cargo {}` failed with status {}",
            locked_args.join(" "),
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

    let stdout = String::from_utf8(output.stdout).map_err(|err| {
        format!(
            "`cargo {}` produced non-UTF8 stdout: {err}",
            locked_args.join(" ")
        )
    })?;
    let stderr = String::from_utf8(output.stderr).map_err(|err| {
        format!(
            "`cargo {}` produced non-UTF8 stderr: {err}",
            locked_args.join(" ")
        )
    })?;
    Ok(CargoOutput { stdout, stderr })
}

fn run_feature_run(root: &Path, run: &FeatureRun) -> Result<(), String> {
    // 1. Check library target alone first so `[dev-dependencies]` cannot mask missing normal deps.
    let check_args = run.cargo_args("check", &["--lib"]);
    run_cargo_output(root, &check_args)?;

    // 2. Run independent unit + integration tests for this feature combination
    //    (doc-tests are verified across the full workspace in the dedicated `[Doctests]` stage).
    let test_args = run.cargo_args("test", &["--lib", "--tests"]);
    let stdout = run_cargo_output(root, &test_args)?;
    let summary = matrix::parse_test_summary(&stdout)?;
    if summary.failed > 0 {
        return Err(format!(
            "`{}` reported {} failing test(s)",
            run.label(),
            summary.failed
        ));
    }
    log_stdout(&format!(
        "  ok: {} ({} passed, {} ignored)",
        run.label(),
        summary.passed,
        summary.ignored
    ));
    Ok(())
}

fn run_postgres_gate(root: &Path) -> Result<(), String> {
    let pg_url = env::var(PG_URL_ENV)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let Some(secret_url) = pg_url else {
        log_stdout("SVRKIT_TEST_PG_URL integration test: skipped (SVRKIT_TEST_PG_URL unset)");
        return Ok(());
    };

    log_stdout("==> [PostgreSQL] Running ignored integration tests (`SVRKIT_TEST_PG_URL` set)");
    let mut total_passed = 0usize;
    for &target in PG_GATE_TARGETS {
        let args = target.cargo_args();
        let label = target.label();
        let stdout = run_cargo_output_redacted(root, &args, Some(&secret_url))?;
        let summary = matrix::verify_min_passed(&label, &stdout, target.min_passed)?;
        total_passed += summary.passed;
        log_stdout(&format!("  ok: {label} ({} passed)", summary.passed));
    }
    log_stdout(&format!(
        "SVRKIT_TEST_PG_URL integration test: ran (passed) ({total_passed} passed across {} targets)",
        PG_GATE_TARGETS.len()
    ));
    Ok(())
}

fn run_check_arch() -> Result<(PathBuf, CargoMetadata), String> {
    let root = workspace_root()?;

    log_stdout("==> [SK-AR-01] Auditing workspace DAG, feature gating & required targets");
    let metadata_raw = run_cargo_output(
        &root,
        &owned_args(&["metadata", "--no-deps", "--format-version", "1"]),
    )?;
    let metadata: CargoMetadata = serde_json::from_str(&metadata_raw)
        .map_err(|err| format!("failed to parse cargo metadata JSON: {err}"))?;
    dag::verify_workspace_dag(&metadata)?;
    dag::verify_required_targets(&metadata)?;

    log_stdout("==> [SK-AR-02] Auditing pure-core dependencies & Fail-Closed metadata AST");
    dag::verify_pure_core_deps(&metadata)?;
    let library_files = audit::collect_library_rs_files(&root, &metadata)?;
    audit::verify_pure_core_sources(&root, &metadata, &library_files)?;

    log_stdout(
        "==> [Boundaries] Auditing core protocol-purity, DB HTTP-isolation, dual-SQL placeholders, prelude & SLOC budgets",
    );
    audit::verify_core_protocol_purity(&root, &library_files)?;
    audit::verify_db_http_isolation(&root, &library_files)?;
    audit::verify_dual_sql_placeholders(&root, &library_files)?;
    audit::verify_prelude_budget(&root)?;
    audit::verify_production_sloc_budget(&root, &library_files)?;

    log_stdout("==> [SK-AR-07] Auditing library production AST for product-neutrality");
    audit::verify_product_neutrality(&root, &library_files)?;

    log_stdout("==> [Ergonomics] Auditing G1-G7 cognitive-ergonomics structural gates");
    ergonomics::verify_ergonomics_gates(&root, &metadata, &library_files)?;

    log_stdout(
        "==> [Roles] Auditing R1-R5 role-tier DAG, driver DDL allowlist, contracts & README version",
    );
    let mut role_summary = roles::verify_role_dag(&metadata)?;
    role_summary.r5_debt = roles::verify_driver_ddl_allowlist(&root, &library_files)?;
    roles::verify_persistent_mechanism_contracts(&root, &metadata)?;
    roles::verify_readme_version_sync(&root, &metadata)?;
    log_stdout(&format!(
        "  ok: R1-R5 role gates & mechanism contracts passed (debt: R2={}, R3={}, R4={}, R5={})",
        role_summary.r2_debt, role_summary.r3_debt, role_summary.r4_debt, role_summary.r5_debt
    ));

    log_stdout("==> [Docs] Auditing Markdown relative links, workspace paths & root features");
    audit::verify_docs_integrity(&root, &metadata)?;

    Ok((root, metadata))
}

fn run_verify(skip_matrix: bool) -> Result<(), String> {
    let (root, metadata) = run_check_arch()?;

    log_stdout("==> [Isolation] Auditing cargo tree -e normal dependency boundaries");
    matrix::verify_cargo_tree_isolation(&root, run_cargo_output)?;

    log_stdout("==> [Static] Running cargo fmt, clippy -D warnings & --lib --all-features check");
    for cmd in [
        &["fmt", "--all", "--", "--check"][..],
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ][..],
        &[
            "check",
            "--workspace",
            "--exclude",
            "xtask",
            "--exclude",
            "svrkit-compat",
            "--lib",
            "--all-features",
        ][..],
    ] {
        run_cargo_output(&root, &owned_args(cmd))?;
    }

    log_stdout("==> [Workspace] Running shared `cargo test --workspace --all-features`");
    let ws_out = run_cargo_output_full(
        &root,
        &owned_args(&[
            "test",
            "--workspace",
            "--all-features",
            "--lib",
            "--bins",
            "--tests",
        ]),
        None,
    )?;
    let ws_summary = matrix::verify_min_passed("workspace --all-features", &ws_out.stdout, 1)?;
    log_stdout(&format!(
        "  ok: workspace --all-features ({} passed, {} ignored)",
        ws_summary.passed, ws_summary.ignored
    ));

    log_stdout("==> [Contracts] Verifying integration & compatibility suites from workspace run");
    let ws_sections = matrix::parse_workspace_test_sections(&ws_out.stdout, &ws_out.stderr)?;
    let int_section = matrix::extract_integration_target_section(&ws_sections, "integration")?;
    let int_summary = matrix::verify_min_passed("integration", int_section, 1)?;
    log_stdout(&format!(
        "  ok: integration ({} passed)",
        int_summary.passed
    ));

    let compat_section = matrix::extract_integration_target_section(&ws_sections, "compatibility")?;
    let compat = matrix::verify_compatibility_output(compat_section)?;
    log_stdout(&format!(
        "  ok: compatibility ({} passed: {})",
        compat.summary.passed,
        format_suite_counts(&compat.suite_counts)
    ));

    let iam_section = matrix::extract_integration_target_section(&ws_sections, "iam_contracts")?;
    let iam_contracts = matrix::verify_iam_contracts_output(iam_section)?;
    log_stdout(&format!(
        "  ok: iam_contracts ({} passed: {})",
        iam_contracts.summary.passed,
        format_suite_counts(&iam_contracts.suite_counts)
    ));

    log_stdout("==> [Doctests] Running `cargo test --workspace --doc --all-features`");
    let doc_out = run_cargo_output(
        &root,
        &owned_args(&["test", "--workspace", "--doc", "--all-features"]),
    )?;
    let doc_summary = matrix::verify_min_passed("workspace --doc", &doc_out, MIN_DOCTEST_COUNT)?;
    log_stdout(&format!(
        "  ok: workspace --doc ({} passed >= {MIN_DOCTEST_COUNT}, {} ignored)",
        doc_summary.passed, doc_summary.ignored
    ));

    log_stdout("==> [Examples] Checking and testing all workspace examples");
    run_cargo_output(
        &root,
        &owned_args(&["check", "--workspace", "--examples", "--all-features"]),
    )?;
    for (pkg, example) in metadata.workspace_examples() {
        let ex_out = run_cargo_output(
            &root,
            &owned_args(&["test", "-p", &pkg, "--example", &example, "--all-features"]),
        )?;
        let min_tests = usize::from(REQUIRED_EXAMPLES.contains(&example.as_str()));
        let ex_summary = if min_tests > 0 {
            matrix::verify_min_passed(&format!("example `{example}`"), &ex_out, min_tests)?
        } else {
            matrix::parse_test_summary(&ex_out)?
        };
        if ex_summary.failed > 0 {
            return Err(format!("example `{example}` reported failing tests"));
        }
        log_stdout(&format!(
            "  ok: example `{example}` ({} passed)",
            ex_summary.passed
        ));
    }

    if skip_matrix {
        log_stdout("==> [Matrix] Skipped (`--skip-matrix`)");
    } else {
        log_stdout("==> [Matrix] Running independent root `svrkit` feature checks & tests");
        for run in matrix::build_root_feature_matrix(&metadata)? {
            run_feature_run(&root, &run)?;
        }

        log_stdout(
            "==> [Sub-crates] Running independent `--no-default-features` & isolated feature checks",
        );
        for run in matrix::build_subcrate_no_default_matrix() {
            run_feature_run(&root, &run)?;
        }
    }

    run_postgres_gate(&root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secret_masks_pg_url_in_diagnostics() {
        let secret = "postgres://user:supersecret@127.0.0.1:5432/db";
        let raw = format!("connection failed for {secret} (timeout)");
        let masked = redact_secret(&raw, Some(secret));
        assert!(!masked.contains("supersecret"));
        assert!(masked.contains("[REDACTED_SVRKIT_TEST_PG_URL]"));
        assert_eq!(redact_secret("plain", None), "plain");
    }

    #[test]
    fn inject_locked_arg_covers_cargo_subcommands_and_skips_fmt() {
        assert_eq!(
            inject_locked_arg(&owned_args(&["test", "--workspace"])),
            owned_args(&["test", "--locked", "--workspace"])
        );
        assert_eq!(
            inject_locked_arg(&owned_args(&["metadata", "--no-deps"])),
            owned_args(&["metadata", "--locked", "--no-deps"])
        );
        assert_eq!(
            inject_locked_arg(&owned_args(&["test", "--locked", "--workspace"])),
            owned_args(&["test", "--locked", "--workspace"])
        );
        assert_eq!(
            inject_locked_arg(&owned_args(&["test", "--", "--locked"])),
            owned_args(&["test", "--locked", "--", "--locked"])
        );
        assert_eq!(
            inject_locked_arg(&owned_args(&["fmt", "--all", "--", "--check"])),
            owned_args(&["fmt", "--all", "--", "--check"])
        );
    }

    #[test]
    fn pg_gate_table_covers_postgres_all_features_and_ext_contracts() {
        assert_eq!(PG_GATE_TARGETS.len(), 5);
        let pg = PG_GATE_TARGETS.first().expect("svrkit-db target");
        assert_eq!(
            pg.cargo_args(),
            owned_args(&[
                "test",
                "-p",
                "svrkit-db",
                "--all-features",
                "--test",
                "postgres",
                "--",
                "--ignored",
            ])
        );
        assert_eq!(
            PG_GATE_TARGETS.get(1).map(|t| t.cargo_args()),
            Some(owned_args(&[
                "test",
                "-p",
                "svrkit-iam",
                "--features",
                "identity,access,postgres,testing",
                "--test",
                "postgres_contracts",
                "--",
                "--ignored",
            ]))
        );
        assert_eq!(
            PG_GATE_TARGETS.get(2).map(|t| t.cargo_args()),
            Some(owned_args(&[
                "test",
                "-p",
                "svrkit-ledger",
                "--features",
                "postgres,testing",
                "--test",
                "postgres_contracts",
                "--",
                "--ignored",
            ]))
        );
        assert_eq!(
            PG_GATE_TARGETS.get(3).map(|t| t.cargo_args()),
            Some(owned_args(&[
                "test",
                "-p",
                "svrkit-payment",
                "--features",
                "postgres,testing",
                "--test",
                "postgres_contracts",
                "--",
                "--ignored",
            ]))
        );
        assert_eq!(
            PG_GATE_TARGETS.get(4).map(|t| t.cargo_args()),
            Some(owned_args(&[
                "test",
                "-p",
                "svrkit-workflow",
                "--features",
                "postgres,testing",
                "--test",
                "postgres_contracts",
                "--",
                "--ignored",
            ]))
        );
    }
}
