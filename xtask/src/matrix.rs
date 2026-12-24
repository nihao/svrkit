//! Declarative `cargo tree -e normal` isolation rules, dynamic root/sub-crate feature test
//! matrix (checking `--lib` without dev-dependencies before running tests), and libtest/doctest
//! output assertions for `docs/rd-plan.md` §7.

use std::collections::BTreeSet;
use std::path::Path;

use crate::dag::CargoMetadata;

pub const MIN_DOCTEST_COUNT: usize = 10;
pub const MIN_PG_IGNORED_TESTS: usize = 5;

const REQUIRED_COMPAT_SUITES: &[&str] = &["sport_contracts", "tproject_contracts"];
const EXTRA_ROOT_FEATURE_COMBOS: &[&str] = &["toml,dotenv", "http,auth"];

/// Foundation crates verified together under `--no-default-features` (zero Tokio).
pub const PURE_FOUNDATION_CRATES: &[&str] = &["svrkit-core", "svrkit-config", "svrkit-runtime"];

/// Optional-feature sub-crates verified individually under `--no-default-features` so cross-crate
/// feature unification cannot mask missing feature gates (`--all-features` is shared via workspace).
pub const NO_DEFAULT_SUBCRATES: &[&str] = &[
    "svrkit-storage",
    "svrkit-openapi",
    "svrkit-client",
    "svrkit-http",
    "svrkit-testing",
    "svrkit-host",
];

// ---------- Shared forbidden normal-dependency groups ----------

pub const NO_TOKIO_OR_IO: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
    "svrkit-http",
    "svrkit-host",
];

pub const NO_HTTP_DB_OR_MCP: &[&str] = &[
    "axum",
    "svrkit-http",
    "svrkit-host",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db-sqlite",
    "svrkit-db-postgres",
    "svrkit-mcp",
    "svrkit-auth",
    "svrkit-storage",
    "svrkit-openapi",
];

pub const DEFAULT_FACADE_FORBIDDEN: &[&str] = &[
    "svrkit-auth",
    "svrkit-client",
    "reqwest",
    "svrkit-storage",
    "svrkit-openapi",
    "utoipa",
    "schemars",
    "svrkit-db-sqlite",
    "rusqlite",
    "svrkit-db-postgres",
    "sqlx",
    "svrkit-mcp",
    "rmcp",
    "rustls",
    "webpki-roots",
    "ring",
    "aws-lc-rs",
    "native-tls",
    "openssl",
    "tracing-subscriber",
];

pub const HTTP_DEFAULT_FORBIDDEN: &[&str] = &[
    "svrkit-auth",
    "svrkit-host",
    "rustls",
    "rusqlite",
    "sqlx",
    "rmcp",
];

pub const MCP_FORBIDDEN: &[&str] = &[
    "svrkit-host",
    "svrkit-auth",
    "rusqlite",
    "sqlx",
    "svrkit-db-sqlite",
    "svrkit-db-postgres",
    "reqwest",
    "svrkit-client",
    "svrkit-storage",
    "svrkit-openapi",
];

pub const SQLITE_FORBIDDEN: &[&str] = &[
    "svrkit-db-postgres",
    "sqlx",
    "svrkit-host",
    "svrkit-http",
    "axum",
    "rmcp",
    "svrkit-mcp",
];

pub const POSTGRES_FORBIDDEN: &[&str] = &[
    "svrkit-db-sqlite",
    "rusqlite",
    "svrkit-host",
    "svrkit-http",
    "axum",
    "rmcp",
    "svrkit-mcp",
];

#[derive(Debug, Clone, Copy)]
pub struct TreeCheck {
    pub package: &'static str,
    pub no_default_features: bool,
    pub features: Option<&'static str>,
    pub forbidden: &'static [&'static str],
}

impl TreeCheck {
    const fn no_default(package: &'static str, forbidden: &'static [&'static str]) -> Self {
        Self {
            package,
            no_default_features: true,
            features: None,
            forbidden,
        }
    }

    const fn default_of(package: &'static str, forbidden: &'static [&'static str]) -> Self {
        Self {
            package,
            no_default_features: false,
            features: None,
            forbidden,
        }
    }

    const fn single_feature(
        package: &'static str,
        features: &'static str,
        forbidden: &'static [&'static str],
    ) -> Self {
        Self {
            package,
            no_default_features: true,
            features: Some(features),
            forbidden,
        }
    }

    pub fn label(&self) -> String {
        match (self.no_default_features, self.features) {
            (true, Some(f)) => format!("{} --no-default-features --features {f}", self.package),
            (true, None) => format!("{} --no-default-features", self.package),
            (false, Some(f)) => format!("{} --features {f}", self.package),
            (false, None) => format!("{} (default)", self.package),
        }
    }

    pub fn cargo_args(&self) -> Vec<String> {
        let mut args = vec!["tree".to_owned(), "-p".to_owned(), self.package.to_owned()];
        if self.no_default_features {
            args.push("--no-default-features".to_owned());
        }
        if let Some(features) = self.features {
            args.push("--features".to_owned());
            args.push(features.to_owned());
        }
        args.extend(["-e", "normal", "--prefix", "none"].map(str::to_owned));
        args
    }
}

/// Complete `cargo tree -e normal` dependency isolation table for WP-7 §7.
pub const TREE_CHECKS: &[TreeCheck] = &[
    // Zero-Tokio / zero-I/O crates & features
    TreeCheck::no_default("svrkit", NO_TOKIO_OR_IO),
    TreeCheck::default_of("svrkit-core", NO_TOKIO_OR_IO),
    TreeCheck::default_of("svrkit-auth", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-config", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-runtime", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-storage", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-openapi", NO_TOKIO_OR_IO),
    TreeCheck::single_feature("svrkit", "s3-presign", NO_TOKIO_OR_IO),
    TreeCheck::single_feature("svrkit", "auth", NO_TOKIO_OR_IO),
    TreeCheck::single_feature("svrkit", "openapi", NO_TOKIO_OR_IO),
    // Default facade (`http` + `host`): excludes auth/db/mcp/client/storage/openapi & heavy TLS
    TreeCheck::default_of("svrkit", DEFAULT_FACADE_FORBIDDEN),
    TreeCheck::default_of("svrkit-http", HTTP_DEFAULT_FORBIDDEN),
    // Client / AI client: zero axum/http/host/db/mcp
    TreeCheck::no_default("svrkit-client", NO_HTTP_DB_OR_MCP),
    TreeCheck::single_feature("svrkit", "ai-client", NO_HTTP_DB_OR_MCP),
    TreeCheck::single_feature("svrkit", "client", NO_HTTP_DB_OR_MCP),
    // MCP: zero host/db/client/storage/openapi/auth
    TreeCheck::default_of("svrkit-mcp", MCP_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "mcp", MCP_FORBIDDEN),
    // DB adapters: mutually isolated and zero host/http/mcp
    TreeCheck::default_of("svrkit-db-sqlite", SQLITE_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "db-sqlite", SQLITE_FORBIDDEN),
    TreeCheck::default_of("svrkit-db-postgres", POSTGRES_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "db-postgres", POSTGRES_FORBIDDEN),
];

pub fn verify_cargo_tree_isolation<F>(root: &Path, mut run_output: F) -> Result<(), String>
where
    F: FnMut(&Path, &[String]) -> Result<String, String>,
{
    for check in TREE_CHECKS {
        let args = check.cargo_args();
        let output = run_output(root, &args)?;
        check_tree_output(&check.label(), &output, check.forbidden)?;
    }
    Ok(())
}

pub fn check_tree_output(label: &str, output: &str, forbidden: &[&str]) -> Result<(), String> {
    let present: BTreeSet<&str> = output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for &banned in forbidden {
        if present.contains(banned) {
            return Err(format!(
                "dependency isolation violation for `{label}`: forbidden normal dependency `{banned}` appeared in cargo tree"
            ));
        }
    }
    Ok(())
}

// ---------- Dynamic feature test matrix ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureMode {
    NoDefault,
    Default,
    Only(String),
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureRun {
    pub packages: Vec<String>,
    pub mode: FeatureMode,
}

impl FeatureRun {
    pub fn label(&self) -> String {
        let pkgs = self.packages.join(",");
        match &self.mode {
            FeatureMode::NoDefault => format!("{pkgs} --no-default-features"),
            FeatureMode::Default => format!("{pkgs} (default)"),
            FeatureMode::Only(f) => format!("{pkgs} --no-default-features --features {f}"),
            FeatureMode::All => format!("{pkgs} --all-features"),
        }
    }

    pub fn cargo_args(&self, subcommand: &str, extra: &[&str]) -> Vec<String> {
        let mut args = vec![subcommand.to_owned()];
        for pkg in &self.packages {
            args.push("-p".to_owned());
            args.push(pkg.clone());
        }
        match &self.mode {
            FeatureMode::NoDefault => args.push("--no-default-features".to_owned()),
            FeatureMode::Default => {}
            FeatureMode::Only(f) => {
                args.push("--no-default-features".to_owned());
                args.push("--features".to_owned());
                args.push(f.clone());
            }
            FeatureMode::All => args.push("--all-features".to_owned()),
        }
        args.extend(extra.iter().map(|&s| s.to_owned()));
        args
    }
}

/// Builds the complete independent root `svrkit` feature matrix directly from Cargo metadata:
/// `--no-default-features`, default, every declared public feature individually,
/// `toml,dotenv`, `http,auth`, and `--all-features`.
pub fn build_root_feature_matrix(metadata: &CargoMetadata) -> Result<Vec<FeatureRun>, String> {
    let root_pkg = metadata.workspace_package("svrkit")?;
    let public_features: Vec<&str> = root_pkg
        .features
        .keys()
        .map(String::as_str)
        .filter(|&name| name != "default" && !name.starts_with('_'))
        .collect();

    if public_features.is_empty() {
        return Err("root package `svrkit` declares no public features in metadata".to_owned());
    }

    let declared: BTreeSet<&str> = public_features.iter().copied().collect();
    for &combo in EXTRA_ROOT_FEATURE_COMBOS {
        for part in combo.split(',') {
            if !declared.contains(part) {
                return Err(format!(
                    "required root feature combo `{combo}` references undeclared feature `{part}`"
                ));
            }
        }
    }

    let mut runs = Vec::with_capacity(public_features.len() + EXTRA_ROOT_FEATURE_COMBOS.len() + 3);
    let root = || vec!["svrkit".to_owned()];

    runs.push(FeatureRun {
        packages: root(),
        mode: FeatureMode::NoDefault,
    });
    runs.push(FeatureRun {
        packages: root(),
        mode: FeatureMode::Default,
    });
    for feat in public_features {
        runs.push(FeatureRun {
            packages: root(),
            mode: FeatureMode::Only(feat.to_owned()),
        });
    }
    for &combo in EXTRA_ROOT_FEATURE_COMBOS {
        runs.push(FeatureRun {
            packages: root(),
            mode: FeatureMode::Only(combo.to_owned()),
        });
    }
    runs.push(FeatureRun {
        packages: root(),
        mode: FeatureMode::All,
    });

    Ok(runs)
}

pub fn build_subcrate_no_default_matrix() -> Vec<FeatureRun> {
    let mut runs = Vec::with_capacity(NO_DEFAULT_SUBCRATES.len() + 1);
    runs.push(FeatureRun {
        packages: PURE_FOUNDATION_CRATES
            .iter()
            .map(|&s| s.to_owned())
            .collect(),
        mode: FeatureMode::NoDefault,
    });
    for &crate_name in NO_DEFAULT_SUBCRATES {
        runs.push(FeatureRun {
            packages: vec![crate_name.to_owned()],
            mode: FeatureMode::NoDefault,
        });
    }
    runs
}

// ---------- libtest & rustdoc output parsing / assertions ----------

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestSummary {
    pub suites: usize,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub passed_tests: Vec<String>,
}

pub fn parse_test_summary(stdout: &str) -> Result<TestSummary, String> {
    let mut summary = TestSummary::default();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(idx) = rest.rfind(" ... ok")
        {
            let tail = &rest[idx + " ... ok".len()..];
            if tail.is_empty() || tail.starts_with(" (") {
                summary.passed_tests.push(rest[..idx].to_owned());
            }
            continue;
        }

        let Some(rest) = line.strip_prefix("test result: ") else {
            continue;
        };
        let Some((status, counts)) = rest.split_once('.') else {
            return Err(format!("malformed test summary line: `{line}`"));
        };
        if status.trim() != "ok" {
            summary.failed += 1;
        }
        summary.suites += 1;

        for part in counts.split(';') {
            let part = part.trim();
            if let Some(n) = part.strip_suffix(" passed") {
                summary.passed += parse_count(n, line)?;
            } else if let Some(n) = part.strip_suffix(" failed") {
                summary.failed += parse_count(n, line)?;
            } else if let Some(n) = part.strip_suffix(" ignored") {
                summary.ignored += parse_count(n, line)?;
            }
        }
    }

    if summary.suites == 0 {
        return Err("no `test result:` summary found in cargo test output".to_owned());
    }
    Ok(summary)
}

fn parse_count(raw: &str, line: &str) -> Result<usize, String> {
    raw.trim()
        .parse::<usize>()
        .map_err(|err| format!("invalid count `{raw}` in `{line}`: {err}"))
}

pub fn verify_min_passed(
    label: &str,
    stdout: &str,
    min_passed: usize,
) -> Result<TestSummary, String> {
    let summary = parse_test_summary(stdout)?;
    if summary.failed > 0 {
        return Err(format!(
            "`{label}` reported {} failing test(s)",
            summary.failed
        ));
    }
    if summary.passed < min_passed {
        return Err(format!(
            "`{label}` executed only {} passing test(s), expected at least {min_passed}",
            summary.passed
        ));
    }
    Ok(summary)
}

#[derive(Debug, PartialEq, Eq)]
pub struct CompatReport {
    pub summary: TestSummary,
    pub suite_counts: Vec<(&'static str, usize)>,
}

pub fn verify_compatibility_output(stdout: &str) -> Result<CompatReport, String> {
    let summary = verify_min_passed("compatibility", stdout, 2)?;
    let mut suite_counts = Vec::with_capacity(REQUIRED_COMPAT_SUITES.len());
    for &suite in REQUIRED_COMPAT_SUITES {
        let count = summary
            .passed_tests
            .iter()
            .filter(|name| matches_contract_suite(name, suite))
            .count();
        if count == 0 {
            return Err(format!(
                "`compatibility` executed 0 passing tests for required suite `{suite}` (must not pass silently)"
            ));
        }
        suite_counts.push((suite, count));
    }
    Ok(CompatReport {
        summary,
        suite_counts,
    })
}

fn matches_contract_suite(test_name: &str, suite: &str) -> bool {
    test_name
        .split("::")
        .any(|seg| seg == suite || seg.starts_with(suite))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_meta(json: &str) -> CargoMetadata {
        serde_json::from_str(json).expect("valid cargo metadata fixture")
    }

    #[test]
    fn tree_checks_validate_args_and_isolation_detection() {
        assert!(!TREE_CHECKS.is_empty());
        let first = TREE_CHECKS[0];
        assert_eq!(
            first.cargo_args(),
            vec![
                "tree",
                "-p",
                "svrkit",
                "--no-default-features",
                "-e",
                "normal",
                "--prefix",
                "none",
            ]
        );

        let clean = "svrkit v0.2.0\nsvrkit-core v0.2.0\nserde v1.0.219\n";
        assert!(check_tree_output("svrkit --no-default-features", clean, NO_TOKIO_OR_IO).is_ok());

        for (label, output, banned) in [
            (
                "default",
                "svrkit v0.2.0\nrustls v0.23.43\n",
                DEFAULT_FACADE_FORBIDDEN,
            ),
            (
                "mcp",
                "svrkit-mcp v0.2.0\nsvrkit-host v0.2.0\n",
                MCP_FORBIDDEN,
            ),
            (
                "openapi",
                "svrkit-openapi v0.2.0\naxum v0.8.0\n",
                NO_TOKIO_OR_IO,
            ),
            (
                "sqlite",
                "svrkit-db-sqlite v0.2.0\nsqlx v0.8.0\n",
                SQLITE_FORBIDDEN,
            ),
            (
                "postgres",
                "svrkit-db-postgres v0.2.0\nrusqlite v0.32.0\n",
                POSTGRES_FORBIDDEN,
            ),
        ] {
            assert!(
                check_tree_output(label, output, banned).is_err(),
                "expected isolation failure for `{label}`"
            );
        }
    }

    #[test]
    fn root_feature_matrix_auto_discovers_all_declared_public_features_including_telemetry() {
        let meta = parse_meta(
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["http", "host"],
                        "http": [],
                        "host": [],
                        "auth": [],
                        "toml": [],
                        "dotenv": [],
                        "telemetry": [],
                        "telemetry-tracing": [],
                        "rustls-ring": [],
                        "_internal": []
                    }
                }]
            }"#,
        );
        let runs = build_root_feature_matrix(&meta).expect("matrix builds");
        let labels: Vec<String> = runs.iter().map(FeatureRun::label).collect();

        assert_eq!(labels[0], "svrkit --no-default-features");
        assert_eq!(labels[1], "svrkit (default)");
        assert!(labels.contains(&"svrkit --no-default-features --features telemetry".to_owned()));
        assert!(
            labels
                .contains(&"svrkit --no-default-features --features telemetry-tracing".to_owned())
        );
        assert!(labels.contains(&"svrkit --no-default-features --features rustls-ring".to_owned()));
        assert!(labels.contains(&"svrkit --no-default-features --features toml,dotenv".to_owned()));
        assert!(labels.contains(&"svrkit --no-default-features --features http,auth".to_owned()));
        assert!(!labels.iter().any(|l| l.contains("_internal")));
        assert_eq!(
            labels.last().map(String::as_str),
            Some("svrkit --all-features")
        );
    }

    #[test]
    fn doctest_and_compatibility_parsers_reject_silent_zero_and_missing_suites() {
        let doctest_ok = "\
running 6 tests
test crates/core/src/lib.rs - a (line 1) ... ok
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.10s

running 5 tests
test crates/http/src/lib.rs - b (line 2) ... ok (compile)
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
";
        let summary = verify_min_passed("doctests", doctest_ok, MIN_DOCTEST_COUNT)
            .expect("11 doctests >= 10");
        assert_eq!(summary.passed, 11);
        assert_eq!(summary.ignored, 1);

        let doctest_too_few =
            "test result: ok. 9 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("doctests", doctest_too_few, MIN_DOCTEST_COUNT).is_err());

        let compat_ok = "\
running 3 tests
test sport_contracts::problem_shape ... ok
test sport_contracts::auth_cookie ... ok
test tproject_contracts::cursor_and_sse ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let compat = verify_compatibility_output(compat_ok).expect("both contract suites non-zero");
        assert_eq!(compat.summary.passed, 3);
        assert_eq!(
            compat.suite_counts,
            vec![("sport_contracts", 2), ("tproject_contracts", 1)]
        );

        let compat_missing_tproject = "\
running 2 tests
test sport_contracts::only_one ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        assert!(verify_compatibility_output(compat_missing_tproject).is_err());

        let compat_zero = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n";
        assert!(verify_compatibility_output(compat_zero).is_err());

        let pg_five =
            "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("postgres", pg_five, MIN_PG_IGNORED_TESTS).is_ok());

        let pg_failed =
            "test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("postgres", pg_failed, MIN_PG_IGNORED_TESTS).is_err());
    }
}
