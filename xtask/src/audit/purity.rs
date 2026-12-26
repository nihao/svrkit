//! `SK-AR-02` Fail-Closed pure-core AST audit driven by `[package.metadata.svrkit]`.
//!
//! Every workspace library crate must declare one of:
//! - `pure = true`: every non-test `.rs` file under `src/` is audited under `SK-AR-02`.
//! - `pure_default = true` (with optional `io_modules = [...]`): every non-test `.rs` file under
//!   `src/` except `lib.rs` and modules listed in `io_modules` is audited by default (Fail-Closed).
//! - `pure = false` (with optional `pure_modules = [...]`): only files matching `pure_modules`
//!   are audited under `SK-AR-02`.
//!
//! Stale entries in `io_modules` or `pure_modules` that match zero files fail the gate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, ExprPath, Field, ForeignItem, ImplItem, Item, ItemExternCrate, ItemUse,
    Macro, Path as SynPath, Stmt, TraitItem, Type, UseTree, Variant,
};

use crate::audit::common::{
    expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs, is_colon, is_doc_attr,
    is_joint_colon, is_test_source_path, item_attrs, path_components, read_source_file,
    skip_cfg_test_and_doc, stmt_attrs, strip_workspace_prefix, trait_item_attrs,
};
use crate::dag::{CargoMetadata, Package};

const FORBIDDEN_PURE_CRATES: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower_http",
    "reqwest",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing_subscriber",
    "dotenvy",
    "oauth2",
    "getrandom",
    "rand",
];

const FORBIDDEN_STD_PREFIXES: &[(&str, &str)] = &[("std", "fs"), ("std", "net"), ("std", "env")];

const FORBIDDEN_CLOCK_TYPES: &[&str] = &["SystemTime", "Instant"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CratePurityConfig {
    /// Entire crate (`src/**/*.rs`) is audited under `SK-AR-02`.
    AllPure,
    /// Fail-Closed default-pure crate: every `src/` module except `lib.rs` and `io_modules` is
    /// audited under `SK-AR-02`.
    PureDefault { io_modules: Vec<String> },
    /// Primarily I/O crate with optional explicitly audited `pure_modules`.
    IoDefault { pure_modules: Vec<String> },
}

pub fn package_purity_config(pkg: &Package) -> Result<CratePurityConfig, String> {
    let svrkit_meta = pkg
        .metadata
        .as_ref()
        .and_then(|m| m.get("svrkit"))
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            format!(
                "SK-AR-02 metadata error: missing `[package.metadata.svrkit]` in `{}`",
                pkg.name
            )
        })?;

    let pure_val = svrkit_meta.get("pure").map(|v| {
        v.as_bool().ok_or_else(|| {
            format!(
                "SK-AR-02 metadata error in `{}`: `pure` must be a boolean",
                pkg.name
            )
        })
    });
    let pure = match pure_val {
        Some(res) => Some(res?),
        None => None,
    };

    let pure_default_val = svrkit_meta.get("pure_default").map(|v| {
        v.as_bool().ok_or_else(|| {
            format!(
                "SK-AR-02 metadata error in `{}`: `pure_default` must be a boolean",
                pkg.name
            )
        })
    });
    let pure_default = match pure_default_val {
        Some(res) => Some(res?),
        None => None,
    };

    let io_modules = parse_module_list(pkg, svrkit_meta.get("io_modules"), "io_modules")?;
    let pure_modules = parse_module_list(pkg, svrkit_meta.get("pure_modules"), "pure_modules")?;

    match (pure, pure_default) {
        (Some(true), None | Some(false)) => {
            if !io_modules.is_empty() || !pure_modules.is_empty() {
                return Err(format!(
                    "SK-AR-02 metadata error in `{}`: `pure = true` cannot combine with `io_modules` or `pure_modules`",
                    pkg.name
                ));
            }
            Ok(CratePurityConfig::AllPure)
        }
        (None | Some(false), Some(true)) => {
            if !pure_modules.is_empty() {
                return Err(format!(
                    "SK-AR-02 metadata error in `{}`: `pure_default = true` cannot combine with `pure_modules` (use `io_modules`)",
                    pkg.name
                ));
            }
            Ok(CratePurityConfig::PureDefault { io_modules })
        }
        (Some(false), None | Some(false)) => {
            if !io_modules.is_empty() {
                return Err(format!(
                    "SK-AR-02 metadata error in `{}`: `pure = false` cannot combine with `io_modules` (use `pure_modules`)",
                    pkg.name
                ));
            }
            Ok(CratePurityConfig::IoDefault { pure_modules })
        }
        (Some(true), Some(true)) => Err(format!(
            "SK-AR-02 metadata error in `{}`: cannot set both `pure = true` and `pure_default = true`",
            pkg.name
        )),
        (None, None | Some(false)) => Err(format!(
            "SK-AR-02 metadata error in `{}`: missing explicit purity declaration (`pure = true`, `pure = false`, or `pure_default = true`)",
            pkg.name
        )),
    }
}

fn parse_module_list(
    pkg: &Package,
    value: Option<&serde_json::Value>,
    field: &str,
) -> Result<Vec<String>, String> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or_else(|| {
        format!(
            "SK-AR-02 metadata error in `{}`: `{field}` must be an array of module paths",
            pkg.name
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for elem in arr {
        let s = elem.as_str().ok_or_else(|| {
            format!(
                "SK-AR-02 metadata error in `{}`: `{field}` entries must be strings",
                pkg.name
            )
        })?;
        if s.is_empty()
            || s.starts_with('/')
            || s.ends_with('/')
            || s.ends_with(".rs")
            || s.contains("..")
            || s.contains('\\')
        {
            return Err(format!(
                "SK-AR-02 metadata error in `{}`: invalid `{field}` entry `{s}` (use relative module path without `.rs`, e.g. `readiness/state`)",
                pkg.name
            ));
        }
        if !seen.insert(s.to_owned()) {
            return Err(format!(
                "SK-AR-02 metadata error in `{}`: duplicate `{field}` entry `{s}`",
                pkg.name
            ));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

/// Checks whether a source file relative to `<crate>/src/` matches a declared module path such as
/// `"sqlite"` (matching `sqlite.rs` or `sqlite/...`) or `"readiness/state"` (matching
/// `readiness/state.rs` or `readiness/state/...`).
pub(crate) fn src_rel_matches_module(src_rel: &[&str], module_spec: &str) -> bool {
    let spec_parts: Vec<&str> = module_spec.split('/').collect();
    if spec_parts.is_empty() || src_rel.len() < spec_parts.len() {
        return false;
    }
    let last_idx = spec_parts.len() - 1;
    for idx in 0..last_idx {
        if src_rel.get(idx) != spec_parts.get(idx) {
            return false;
        }
    }
    let Some(&spec_last) = spec_parts.get(last_idx) else {
        return false;
    };
    let Some(&actual) = src_rel.get(last_idx) else {
        return false;
    };
    if src_rel.len() == spec_parts.len() {
        actual.strip_suffix(".rs") == Some(spec_last)
    } else {
        actual == spec_last
    }
}

struct CratePurityEntry<'a> {
    pkg_name: &'a str,
    src_root_rel: PathBuf,
    config: CratePurityConfig,
}

pub fn verify_pure_core_sources(
    root: &Path,
    metadata: &CargoMetadata,
    files: &[PathBuf],
) -> Result<(), String> {
    verify_pure_core_sources_with_reader(root, metadata, files, read_source_file)
}

fn verify_pure_core_sources_with_reader<R>(
    root: &Path,
    metadata: &CargoMetadata,
    files: &[PathBuf],
    mut read_src: R,
) -> Result<(), String>
where
    R: FnMut(&Path, &Path) -> Result<String, String>,
{
    let mut crate_entries = Vec::new();
    for pkg in metadata.workspace_packages() {
        if matches!(pkg.name.as_str(), "xtask" | "svrkit-compat") {
            continue;
        }
        let config = package_purity_config(pkg)?;
        let manifest_abs = root.join(&pkg.manifest_path);
        let crate_dir = manifest_abs.parent().ok_or_else(|| {
            format!(
                "SK-AR-02 metadata error: unable to derive crate dir for `{}`",
                pkg.name
            )
        })?;
        let src_root_rel = strip_workspace_prefix(root, &crate_dir.join("src"));
        crate_entries.push(CratePurityEntry {
            pkg_name: pkg.name.as_str(),
            src_root_rel,
            config,
        });
    }

    // Track matched module declarations so stale `io_modules` / `pure_modules` entries fail closed.
    let mut matched_specs: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut scanned = 0usize;

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        let Some((entry, src_rel_path)) = crate_entries
            .iter()
            .filter_map(|e| rel.strip_prefix(&e.src_root_rel).ok().map(|sub| (e, sub)))
            .max_by_key(|(e, _)| e.src_root_rel.components().count())
        else {
            return Err(format!(
                "SK-AR-02 internal error: unable to map `{}` to a workspace crate",
                rel.display()
            ));
        };

        let src_parts = path_components(src_rel_path);
        let should_audit = match &entry.config {
            CratePurityConfig::AllPure => true,
            CratePurityConfig::PureDefault { io_modules } => {
                if src_parts.as_slice() == ["lib.rs"] {
                    false
                } else {
                    let mut is_io = false;
                    for spec in io_modules {
                        if src_rel_matches_module(&src_parts, spec) {
                            matched_specs
                                .entry(entry.pkg_name)
                                .or_default()
                                .insert(spec.clone());
                            is_io = true;
                        }
                    }
                    !is_io
                }
            }
            CratePurityConfig::IoDefault { pure_modules } => {
                let mut is_pure = false;
                for spec in pure_modules {
                    if src_rel_matches_module(&src_parts, spec) {
                        matched_specs
                            .entry(entry.pkg_name)
                            .or_default()
                            .insert(spec.clone());
                        is_pure = true;
                    }
                }
                is_pure
            }
        };

        if should_audit {
            scanned += 1;
            let raw = read_src(path, &rel)?;
            audit_pure_core_source(&rel, &raw)?;
        }
    }

    for entry in &crate_entries {
        let matched = matched_specs.get(entry.pkg_name);
        match &entry.config {
            CratePurityConfig::AllPure => {}
            CratePurityConfig::PureDefault { io_modules } => {
                for spec in io_modules {
                    if !matched.is_some_and(|set| set.contains(spec)) {
                        return Err(format!(
                            "SK-AR-02 stale metadata in `{}`: `io_modules` entry `{spec}` matched 0 production files under `{}`",
                            entry.pkg_name,
                            entry.src_root_rel.display()
                        ));
                    }
                }
            }
            CratePurityConfig::IoDefault { pure_modules } => {
                for spec in pure_modules {
                    if !matched.is_some_and(|set| set.contains(spec)) {
                        return Err(format!(
                            "SK-AR-02 stale metadata in `{}`: `pure_modules` entry `{spec}` matched 0 production files under `{}`",
                            entry.pkg_name,
                            entry.src_root_rel.display()
                        ));
                    }
                }
            }
        }
    }

    if scanned == 0 {
        return Err(format!(
            "SK-AR-02 pure-core audit matched 0 library source files under `{}`",
            root.display()
        ));
    }
    Ok(())
}

pub fn audit_pure_core_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = PureCoreVisitor {
        rel,
        std_aliases: BTreeSet::from(["std".to_owned()]),
        clock_aliases: FORBIDDEN_CLOCK_TYPES
            .iter()
            .map(|&s| s.to_owned())
            .collect(),
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

struct PureCoreVisitor<'a> {
    rel: &'a Path,
    std_aliases: BTreeSet<String>,
    clock_aliases: BTreeSet<String>,
    violation: Option<String>,
}

impl PureCoreVisitor<'_> {
    fn fail(&mut self, detail: impl std::fmt::Display) {
        if self.violation.is_none() {
            self.violation = Some(format!(
                "SK-AR-02 violation in `{}`: {detail}",
                self.rel.display()
            ));
        }
    }

    fn check_segments(&mut self, segs: &[String], allow_single_crate: bool) {
        if self.violation.is_some() {
            return;
        }
        let Some(first) = segs.first().map(String::as_str) else {
            return;
        };
        if (allow_single_crate || segs.len() >= 2) && FORBIDDEN_PURE_CRATES.contains(&first) {
            self.fail(format!(
                "forbidden pure-core crate reference `{}`",
                segs.join("::")
            ));
            return;
        }
        if let Some(second) = segs.get(1).map(String::as_str)
            && self.std_aliases.contains(first)
            && FORBIDDEN_STD_PREFIXES
                .iter()
                .any(|&(_, module)| module == second)
        {
            self.fail(format!("forbidden pure-core reference `{first}::{second}`"));
            return;
        }
        for pair in segs.windows(2) {
            if let [lhs, rhs] = pair
                && self.clock_aliases.contains(lhs)
                && rhs == "now"
            {
                self.fail(format!(
                    "forbidden pure-core wall/monotonic clock call `{lhs}::now`"
                ));
                return;
            }
        }
    }

    fn check_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        if self.violation.is_some() {
            return;
        }
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.check_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                self.check_segments(prefix, true);
                prefix.pop();
            }
            UseTree::Rename(r) => {
                let original = r.ident.to_string();
                let alias = r.rename.to_string();
                if prefix.is_empty() && original == "std" {
                    self.std_aliases.insert(alias.clone());
                }
                if FORBIDDEN_CLOCK_TYPES.contains(&original.as_str()) {
                    self.clock_aliases.insert(alias);
                }
                prefix.push(original);
                self.check_segments(prefix, true);
                prefix.pop();
            }
            UseTree::Glob(_) => {
                self.check_segments(prefix, true);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(prefix, item);
                }
            }
        }
    }

    fn scan_token_stream_paths(&mut self, tokens: TokenStream) {
        let items: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0;
        while let Some(tok) = items.get(i) {
            if self.violation.is_some() {
                break;
            }
            match tok {
                TokenTree::Group(group) => {
                    self.scan_token_stream_paths(group.stream());
                    i += 1;
                }
                TokenTree::Ident(ident) => {
                    let leading_colon = i >= 2
                        && items.get(i - 2).is_some_and(is_joint_colon)
                        && items.get(i - 1).is_some_and(is_colon);
                    let mut chain = vec![ident.to_string()];
                    i += 1;
                    while let (Some(c1), Some(c2), Some(TokenTree::Ident(next))) =
                        (items.get(i), items.get(i + 1), items.get(i + 2))
                        && is_joint_colon(c1)
                        && is_colon(c2)
                    {
                        chain.push(next.to_string());
                        i += 3;
                    }
                    self.check_segments(&chain, leading_colon);
                }
                _ => {
                    i += 1;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for PureCoreVisitor<'_> {
    skip_cfg_test_and_doc!();

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let name = node.ident.to_string();
        if FORBIDDEN_PURE_CRATES.contains(&name.as_str()) {
            self.fail(format!("forbidden pure-core `extern crate {name}`"));
            return;
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        let mut prefix = Vec::new();
        self.check_use_tree(&mut prefix, &node.tree);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if let Some(qself) = &node.qself
            && let Type::Path(tp) = qself.ty.as_ref()
            && let Some(last_ty) = tp.path.segments.last()
            && self.clock_aliases.contains(&last_ty.ident.to_string())
            && node
                .path
                .segments
                .first()
                .is_some_and(|seg| seg.ident == "now")
        {
            self.fail(format!(
                "forbidden pure-core wall/monotonic clock call `<{}>::now`",
                last_ty.ident
            ));
            return;
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_path(&mut self, node: &'ast SynPath) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_segments(&segs, node.leading_colon.is_some());
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_path(&node.path);
        self.scan_token_stream_paths(node.tokens.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::audit::common::collect_library_rs_files;

    #[test]
    fn src_rel_module_matcher_handles_files_and_nested_dirs() {
        assert!(src_rel_matches_module(&["sqlite.rs"], "sqlite"));
        assert!(src_rel_matches_module(&["sqlite", "mod.rs"], "sqlite"));
        assert!(src_rel_matches_module(&["sqlite", "ddl.rs"], "sqlite"));
        assert!(!src_rel_matches_module(&["sqlite_extra.rs"], "sqlite"));
        assert!(src_rel_matches_module(
            &["readiness", "state.rs"],
            "readiness/state"
        ));
        assert!(src_rel_matches_module(
            &["readiness", "state", "mod.rs"],
            "readiness/state"
        ));
        assert!(!src_rel_matches_module(
            &["readiness", "registry.rs"],
            "readiness/state"
        ));
    }

    #[test]
    fn pure_core_metadata_audits_real_workspace_and_catches_injections() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()))
            .current_dir(root)
            .args([
                "metadata",
                "--offline",
                "--no-deps",
                "--format-version",
                "1",
            ])
            .output()
            .expect("spawn cargo metadata");
        assert!(output.status.success(), "cargo metadata failed");
        let meta: CargoMetadata =
            serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
        let files = collect_library_rs_files(root, &meta).expect("collect files");

        verify_pure_core_sources(root, &meta, &files).expect("workspace passes SK-AR-02");

        for (target, bad_src) in [
            (
                "crates/kernel/http/src/problem.rs",
                "pub fn bad() { let _ = tokio::spawn(async {}); }",
            ),
            (
                "crates/infra/postgres/src/sqlstate.rs",
                "pub fn bad() { let _ = std::env::var(\"X\"); }",
            ),
            ("crates/mech/iam/src/port.rs", "use getrandom::getrandom;"),
            (
                "crates/mech/workflow/src/port.rs",
                "use tokio::sync::Mutex;",
            ),
            (
                "crates/mech/ledger/src/port.rs",
                "pub fn bad() { let _ = std::time::SystemTime::now(); }",
            ),
        ] {
            let err = verify_pure_core_sources_with_reader(root, &meta, &files, |p, rel| {
                if rel == Path::new(target) {
                    Ok(bad_src.to_owned())
                } else {
                    read_source_file(p, rel)
                }
            })
            .expect_err("must catch injected SK-AR-02 violation");
            assert!(err.contains(target), "error `{err}` should name `{target}`");
        }
    }

    #[test]
    fn pure_core_ast_avoids_false_positives_and_catches_subtle_violations() {
        let clean = r#"
            //! Zero-Tokio, no SystemTime::now, no std::env or std::fs in production!
            // Comments citing tokio::spawn, axum::Router, Instant::now are ignored.
            use std::time::{Duration, SystemTime};

            pub struct ClockSnapshot {
                pub now: SystemTime,
                pub tower: usize,
            }

            pub fn unix_epoch() -> SystemTime {
                SystemTime::UNIX_EPOCH
            }

            pub fn format_rule() -> String {
                let msg = "never call std::fs, std::env::var, tokio::spawn, or SystemTime::now";
                format!("rule: {msg} (std::net)")
            }

            #[cfg(test)]
            mod tests {
                use std::{env, fs};
                use std::time::{Instant, SystemTime};

                #[test]
                fn test_helpers_may_use_io_and_clock() {
                    let _ = env::var("HOME");
                    let _ = fs::read_to_string("a");
                    let _ = SystemTime::now();
                    let _ = Instant::now();
                }
            }
        "#;
        assert!(
            audit_pure_core_source(Path::new("crates/kernel/http/src/problem.rs"), clean).is_ok()
        );

        let cfg_test_file = r#"
            #![cfg(test)]
            fn helper() { let _ = std::env::var("HOME"); }
        "#;
        assert!(
            audit_pure_core_source(Path::new("crates/kernel/core/src/helper.rs"), cfg_test_file)
                .is_ok()
        );

        for violation in [
            "pub fn bad() { let _ = std::fs::read_to_string(\"a\"); }",
            "use std::{env, net::TcpStream};",
            "use std::env as my_env; pub fn bad() { let _ = my_env::var(\"X\"); }",
            "use std as s; pub fn bad() { let _ = s::fs::read(\"a\"); }",
            "use std::time::SystemTime as Clock; pub fn bad() { let _ = Clock::now(); }",
            "pub fn bad() { let _ = <std::time::SystemTime>::now(); }",
            "pub fn bad() { let _ = std::time::Instant::now(); }",
            "pub fn bad() -> String { format!(\"{:?}\", std::env::var(\"HOME\")) }",
            "pub fn bad() { let _ = vec![std::time::SystemTime::now()]; }",
            "use tokio::sync::Mutex;",
            "use tower_http::cors::CorsLayer;",
            "extern crate axum;",
            "use rustls::ClientConfig;",
            "use tracing_subscriber::EnvFilter;",
            "use oauth2::basic::BasicClient;",
            "use getrandom::getrandom;",
            "#[tokio::main] async fn main() {}",
            "#[cfg(not(test))] pub fn prod_clock() { let _ = std::time::Instant::now(); }",
            "#[cfg(any(test, feature = \"extra\"))] pub fn dual() { let _ = std::net::TcpListener::bind(\"0:0\"); }",
        ] {
            assert!(
                audit_pure_core_source(Path::new("crates/kernel/http/src/problem.rs"), violation)
                    .is_err(),
                "expected pure-core AST violation for `{violation}`"
            );
        }
    }
}
