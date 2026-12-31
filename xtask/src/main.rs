#![forbid(unsafe_code)]
//! Workspace architecture gate and verification runner (`cargo run -p xtask -- check-arch|verify`).

mod arch;
mod ast;
mod verify;

use std::env;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use svrkit_arch_gate::{CargoMetadata, load_workspace_metadata};

pub const PG_URL_ENV: &str = "SVRKIT_TEST_PG_URL";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("check-arch") if args.len() == 1 => {
            run_check_arch(false).map(|_| "xtask check-arch: ALL ARCHITECTURE GATES PASSED")
        }
        Some("verify") => match args.get(1..).unwrap_or_default() {
            [] => verify::run_verify(false).map(|()| "xtask verify: ALL GATES PASSED"),
            [flag] if flag == "--skip-tree" => {
                verify::run_verify(true).map(|()| "xtask verify: ALL GATES PASSED")
            }
            rest => Err(format!(
                "usage: cargo run -p xtask -- verify [--skip-tree] (unexpected {rest:?})"
            )),
        },
        _ => Err("usage: cargo run -p xtask -- <check-arch | verify [--skip-tree]>".to_owned()),
    };
    match res {
        Ok(msg) => {
            log_out(msg);
            ExitCode::SUCCESS
        }
        Err(err) => {
            log_err(&format!("xtask FAILED: {err}"));
            ExitCode::FAILURE
        }
    }
}

pub fn run_check_arch(skip_tree: bool) -> Result<(PathBuf, CargoMetadata), String> {
    let root = workspace_root()?;
    log_out("==> [R1-R7] Auditing role DAG, workspace dependencies, and README version");
    let metadata = load_workspace_metadata(&root).map_err(|err| err.to_string())?;
    arch::verify_roles_and_dag(&metadata)?;
    arch::verify_workspace_deps_centralized(&root, &metadata)?;
    arch::verify_readme_version(&root)?;

    log_out(
        "==> [AST] Auditing SK-AR-02 purity, isolation, PG hygiene, G2/G7 layout, dual-class Config, module direction, single import/const, and SLOC/line limits",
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

pub fn is_offline_env() -> bool {
    svrkit_arch_gate::is_offline_env()
}

pub fn run_cargo_output(
    root: &Path,
    args: &[String],
    secret: Option<&str>,
) -> Result<String, String> {
    svrkit_arch_gate::run_cargo_output(root, args, secret).map_err(|err| err.to_string())
}
