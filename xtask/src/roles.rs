//! Five-role workspace architecture gates (`R1`–`R6`) and README version consistency audit:
//! - `R1`: `kernel` crates depend only on `kernel`.
//! - `R2`: `infra` crates depend only on `kernel` (plus explicit intra-infra allowlist);
//!   `infra -> mechanism` and `infra -> provider` are forbidden.
//! - `R3`: `mechanism` default deps are `kernel`-only; `mechanism -> infra` edges must be
//!   optional (feature-gated). `mechanism -> provider` is forbidden.
//! - `R4`: `mechanism -> mechanism` direct edges are forbidden.
//! - `R5`: `CREATE TABLE` statements in database driver crates (`svrkit-db`) are restricted to
//!   the infrastructure table allowlist (`_schema_migrations`, `idempotency_receipts`,
//!   `outbox_jobs`, `db_sequences`).
//! - `R6`: `provider` crates (`crates/providers/*`) may depend on `kernel` plus optional
//!   `infra` / `mechanism` edges; `provider -> provider`, `provider -> host`, and
//!   `provider -> tooling` are forbidden.
//! - Version sync: `README.md` title version must match the workspace version.
//!
//! Pre-existing violations scheduled for S5/S6 are tracked in ratchet debt lists: stale entries
//! fail the gate so debt shrinks monotonically to zero.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ForeignItem, ImplItem, Item, LitStr, Macro, Stmt, TraitItem};

use crate::audit::{
    expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs, is_doc_attr,
    is_test_source_path, item_attrs, stmt_attrs, trait_item_attrs,
};
use crate::dag::{CargoMetadata, Package};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrateRole {
    Kernel,
    Infra,
    Mechanism,
    Provider,
    Host,
    Tooling,
}

impl CrateRole {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "kernel" => Ok(Self::Kernel),
            "infra" => Ok(Self::Infra),
            "mechanism" => Ok(Self::Mechanism),
            "provider" => Ok(Self::Provider),
            "host" => Ok(Self::Host),
            "tooling" => Ok(Self::Tooling),
            other => Err(format!(
                "unrecognized `[package.metadata.svrkit].role = {other:?}` (expected kernel/infra/mechanism/provider/host/tooling)"
            )),
        }
    }

    pub const fn expected_dir_group(self) -> Option<&'static str> {
        match self {
            Self::Kernel => Some("kernel"),
            Self::Infra => Some("infra"),
            Self::Mechanism => Some("mech"),
            Self::Provider => Some("providers"),
            Self::Host => Some("host"),
            Self::Tooling => None,
        }
    }
}

/// Permanent intra-infra edge permitted under R2 (S3 provider builds on hardened HTTP client).
const R2_ALLOWED_INTRA_INFRA_EDGES: &[(&str, &str)] =
    &[("svrkit-object-store", "svrkit-http-client")];

/// Pre-S5 R2 transitional debt (`infra -> mechanism`), drained to empty in S5.
const R2_INFRA_TO_MECH_DEBT: &[(&str, &str)] = &[];

/// Pre-S6 R3 transitional debt (non-optional `mechanism -> infra`), drained to empty in S6.
const R3_NON_OPTIONAL_INFRA_DEBT: &[(&str, &str)] = &[];

/// Pre-S5 R4 transitional debt (`mechanism -> mechanism`), drained to empty in S5.
const R4_MECH_TO_MECH_DEBT: &[(&str, &str)] = &[];

/// Infrastructure tables permanently permitted in DB driver crates under R5.
const R5_INFRA_TABLES: &[&str] = &[
    "_schema_migrations",
    "idempotency_receipts",
    "outbox_jobs",
    "db_sequences",
];

/// Infra driver source files allowed to parameterize their single infrastructure table (`{q}`).
const R5_DYNAMIC_INFRA_DDL_FILES: &[&str] = &[];

/// Pre-S5 R5 DDL debt (`(rel_path, table_token)`), drained to empty in S5 when IAM moves out of
/// `svrkit-sqlite` and `svrkit-postgres`.
const R5_DDL_DEBT: &[(&str, &str)] = &[];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RoleGateSummary {
    pub r2_debt: usize,
    pub r3_debt: usize,
    pub r4_debt: usize,
    pub r5_debt: usize,
}

pub fn package_role(pkg: &Package) -> Result<CrateRole, String> {
    let raw = pkg
        .metadata
        .as_ref()
        .and_then(|m| m.get("svrkit"))
        .and_then(|s| s.get("role"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!(
                "missing `[package.metadata.svrkit].role` in workspace crate `{}`",
                pkg.name
            )
        })?;
    CrateRole::parse(raw)
}

pub fn verify_role_dag(metadata: &CargoMetadata) -> Result<RoleGateSummary, String> {
    let ws_pkgs = metadata.workspace_packages();
    let mut roles: BTreeMap<&str, CrateRole> = BTreeMap::new();

    for pkg in &ws_pkgs {
        let role = package_role(pkg)?;
        verify_dir_matches_role(pkg, role)?;
        roles.insert(pkg.name.as_str(), role);
    }

    let r2_debt_allow: BTreeSet<(&str, &str)> = R2_INFRA_TO_MECH_DEBT.iter().copied().collect();
    let r3_debt_allow: BTreeSet<(&str, &str)> =
        R3_NON_OPTIONAL_INFRA_DEBT.iter().copied().collect();
    let r4_debt_allow: BTreeSet<(&str, &str)> = R4_MECH_TO_MECH_DEBT.iter().copied().collect();

    let mut r2_matched = BTreeSet::new();
    let mut r3_matched = BTreeSet::new();
    let mut r4_matched = BTreeSet::new();

    for pkg in &ws_pkgs {
        let Some(&from_role) = roles.get(pkg.name.as_str()) else {
            continue;
        };
        for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
            let Some(&to_role) = roles.get(dep.name.as_str()) else {
                continue;
            };
            let edge = (pkg.name.as_str(), dep.name.as_str());

            match from_role {
                CrateRole::Kernel => {
                    if to_role != CrateRole::Kernel {
                        return Err(format!(
                            "R1 violation: kernel crate `{}` must only depend on kernel crates, found `{}` ({to_role:?})",
                            pkg.name, dep.name
                        ));
                    }
                }
                CrateRole::Infra => match to_role {
                    CrateRole::Kernel => {}
                    CrateRole::Infra => {
                        if !R2_ALLOWED_INTRA_INFRA_EDGES.contains(&edge) {
                            return Err(format!(
                                "R2 violation: disallowed intra-infra edge `{}` -> `{}`",
                                pkg.name, dep.name
                            ));
                        }
                    }
                    CrateRole::Mechanism => {
                        if r2_debt_allow.contains(&edge) {
                            r2_matched.insert(edge);
                        } else {
                            return Err(format!(
                                "R2 violation: infra crate `{}` must not depend on mechanism crate `{}`",
                                pkg.name, dep.name
                            ));
                        }
                    }
                    CrateRole::Provider | CrateRole::Host | CrateRole::Tooling => {
                        return Err(format!(
                            "R2 violation: infra crate `{}` must not depend on `{}` ({to_role:?})",
                            pkg.name, dep.name
                        ));
                    }
                },
                CrateRole::Mechanism => match to_role {
                    CrateRole::Kernel => {}
                    CrateRole::Infra => {
                        if !dep.optional {
                            if r3_debt_allow.contains(&edge) {
                                r3_matched.insert(edge);
                            } else {
                                return Err(format!(
                                    "R3 violation: mechanism crate `{}` must keep infra dependency `{}` optional (feature-gated)",
                                    pkg.name, dep.name
                                ));
                            }
                        }
                    }
                    CrateRole::Mechanism => {
                        if r4_debt_allow.contains(&edge) {
                            r4_matched.insert(edge);
                        } else {
                            return Err(format!(
                                "R4 violation: mechanism crate `{}` must not directly depend on sibling mechanism `{}`",
                                pkg.name, dep.name
                            ));
                        }
                    }
                    CrateRole::Provider | CrateRole::Host | CrateRole::Tooling => {
                        return Err(format!(
                            "R3 violation: mechanism crate `{}` must not depend on `{}` ({to_role:?})",
                            pkg.name, dep.name
                        ));
                    }
                },
                CrateRole::Provider => match to_role {
                    CrateRole::Kernel => {}
                    CrateRole::Infra | CrateRole::Mechanism => {
                        if !dep.optional {
                            return Err(format!(
                                "R6 violation: provider crate `{}` must keep `{}` ({to_role:?}) optional (feature-gated)",
                                pkg.name, dep.name
                            ));
                        }
                    }
                    CrateRole::Provider | CrateRole::Host | CrateRole::Tooling => {
                        return Err(format!(
                            "R6 violation: provider crate `{}` must not depend on `{}` ({to_role:?})",
                            pkg.name, dep.name
                        ));
                    }
                },
                CrateRole::Host => {
                    if to_role == CrateRole::Tooling {
                        return Err(format!(
                            "Role DAG violation: host crate `{}` must not depend on tooling `{}`",
                            pkg.name, dep.name
                        ));
                    }
                }
                CrateRole::Tooling => {}
            }
        }
    }

    check_no_stale_edge_debt("R2 (infra -> mechanism)", &r2_debt_allow, &r2_matched)?;
    check_no_stale_edge_debt(
        "R3 (non-optional mechanism -> infra)",
        &r3_debt_allow,
        &r3_matched,
    )?;
    check_no_stale_edge_debt("R4 (mechanism -> mechanism)", &r4_debt_allow, &r4_matched)?;

    Ok(RoleGateSummary {
        r2_debt: r2_matched.len(),
        r3_debt: r3_matched.len(),
        r4_debt: r4_matched.len(),
        r5_debt: 0,
    })
}

fn verify_dir_matches_role(pkg: &Package, role: CrateRole) -> Result<(), String> {
    let parts: Vec<&str> = pkg
        .manifest_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let Some(crates_idx) = parts.iter().position(|&seg| seg == "crates") else {
        return Ok(());
    };
    let Some(&group) = parts.get(crates_idx + 1) else {
        return Err(format!(
            "malformed crate manifest path `{}`",
            pkg.manifest_path.display()
        ));
    };
    let Some(expected) = role.expected_dir_group() else {
        return Err(format!(
            "crate `{}` under `crates/{group}/` cannot have role `{role:?}`",
            pkg.name
        ));
    };
    if group != expected {
        return Err(format!(
            "crate `{}` declares role `{role:?}` (expected `crates/{expected}/`) but lives under `crates/{group}/`",
            pkg.name
        ));
    }
    Ok(())
}

fn check_no_stale_edge_debt(
    label: &str,
    allow: &BTreeSet<(&str, &str)>,
    matched: &BTreeSet<(&str, &str)>,
) -> Result<(), String> {
    for &(from, to) in allow {
        if !matched.contains(&(from, to)) {
            return Err(format!(
                "{label} stale debt entry: `{from}` -> `{to}` is resolved; remove it from the allowlist"
            ));
        }
    }
    Ok(())
}

/// R5: Ensures DB driver crates (`crates/infra/{sqlite,postgres}`) only declare `CREATE TABLE`
/// statements for allowed infrastructure tables (`_schema_migrations`, `idempotency_receipts`,
/// `outbox_jobs`) plus monotonically shrinking pre-S5 debt.
pub fn verify_driver_ddl_allowlist(root: &Path, files: &[PathBuf]) -> Result<usize, String> {
    let debt_allow: BTreeSet<(&str, &str)> = R5_DDL_DEBT.iter().copied().collect();
    let mut debt_matched: BTreeSet<(String, String)> = BTreeSet::new();
    let mut scanned = 0usize;

    for path in files {
        let rel = strip_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !rel_str.starts_with("crates/infra/db/src/") {
            continue;
        }
        scanned += 1;
        let src =
            fs::read_to_string(path).map_err(|err| format!("failed to read `{rel_str}`: {err}"))?;
        let tables = extract_create_table_tokens(&rel, &src)?;
        for table in tables {
            if R5_INFRA_TABLES.contains(&table.as_str()) {
                continue;
            }
            if table == "{q}" && R5_DYNAMIC_INFRA_DDL_FILES.contains(&rel_str.as_str()) {
                continue;
            }
            if debt_allow.contains(&(rel_str.as_str(), table.as_str())) {
                debt_matched.insert((rel_str.clone(), table));
                continue;
            }
            return Err(format!(
                "R5 violation in `{rel_str}`: DB driver crate must not declare `CREATE TABLE {table}` (allowed infra tables: {R5_INFRA_TABLES:?})"
            ));
        }
    }

    if scanned == 0 {
        return Err("R5 audit matched 0 DB driver source files".to_owned());
    }
    for &(rel, table) in &debt_allow {
        if !debt_matched.contains(&(rel.to_owned(), table.to_owned())) {
            return Err(format!(
                "R5 stale DDL debt entry: ({rel:?}, {table:?}) is resolved; remove it from R5_DDL_DEBT"
            ));
        }
    }
    Ok(debt_matched.len())
}

pub fn extract_create_table_tokens(rel: &Path, src: &str) -> Result<Vec<String>, String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(Vec::new());
    }
    let mut visitor = CreateTableVisitor { tables: Vec::new() };
    visitor.visit_file(&file);
    Ok(visitor.tables)
}

struct CreateTableVisitor {
    tables: Vec<String>,
}

impl<'ast> Visit<'ast> for CreateTableVisitor {
    fn visit_item(&mut self, node: &'ast Item) {
        if !has_cfg_test(item_attrs(node)) {
            visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if !has_cfg_test(impl_item_attrs(node)) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if !has_cfg_test(trait_item_attrs(node)) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
        if !has_cfg_test(foreign_item_attrs(node)) {
            visit::visit_foreign_item(self, node);
        }
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if !has_cfg_test(stmt_attrs(node)) {
            visit::visit_stmt(self, node);
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if !has_cfg_test(expr_attrs(node)) {
            visit::visit_expr(self, node);
        }
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if !is_doc_attr(node) {
            visit::visit_attribute(self, node);
        }
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        let value = node.value();
        collect_create_table_names(&value, &mut self.tables);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.scan_tokens(node.tokens.clone());
    }
}

impl CreateTableVisitor {
    fn scan_tokens(&mut self, tokens: TokenStream) {
        for tt in tokens {
            match tt {
                TokenTree::Group(group) => self.scan_tokens(group.stream()),
                TokenTree::Literal(lit) => {
                    if let Ok(lit_str) =
                        syn::parse2::<LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                    {
                        collect_create_table_names(&lit_str.value(), &mut self.tables);
                    }
                }
                _ => {}
            }
        }
    }
}

fn collect_create_table_names(sql: &str, out: &mut Vec<String>) {
    let upper = sql.to_ascii_uppercase();
    let mut offset = 0usize;
    while let Some(found) = upper.get(offset..).and_then(|s| s.find("CREATE TABLE")) {
        let after_pos = offset + found + "CREATE TABLE".len();
        let Some(tail) = sql.get(after_pos..) else {
            break;
        };
        let mut tokens = tail.split_whitespace();
        let mut next = tokens.next();
        if next.is_some_and(|t| t.eq_ignore_ascii_case("IF")) {
            let _ = tokens.next(); // NOT
            let _ = tokens.next(); // EXISTS
            next = tokens.next();
        }
        if let Some(raw_name) = next {
            let clean = raw_name
                .trim_end_matches('(')
                .trim_matches('"')
                .trim_matches('`');
            if !clean.is_empty() {
                out.push(clean.to_owned());
            }
        }
        offset = after_pos;
    }
}

/// Ensures the first heading in `README.md` matches the workspace root package version.
/// Persistent mechanism crates required to provide `src/port.rs`, a `testing` feature with
/// memory reference impl + contract suite, and `tests/postgres_contracts.rs`.
const PERSISTENT_MECHANISM_CRATES: &[&str] = &[
    "svrkit-iam",
    "svrkit-ledger",
    "svrkit-payment",
    "svrkit-workflow",
];

pub fn verify_persistent_mechanism_contracts(
    root: &Path,
    metadata: &CargoMetadata,
) -> Result<(), String> {
    for &crate_name in PERSISTENT_MECHANISM_CRATES {
        let pkg = metadata.workspace_package(crate_name)?;
        let manifest_dir = Path::new(&pkg.manifest_path)
            .parent()
            .ok_or_else(|| format!("invalid manifest_path for `{crate_name}`"))?;
        let dir = if manifest_dir.is_absolute() {
            manifest_dir.to_path_buf()
        } else {
            root.join(manifest_dir)
        };

        if !dir.join("src/port.rs").is_file() {
            return Err(format!(
                "contract coverage violation: persistent mechanism `{crate_name}` is missing `src/port.rs`"
            ));
        }
        if !pkg.features.contains_key("testing") {
            return Err(format!(
                "contract coverage violation: persistent mechanism `{crate_name}` is missing `[features].testing`"
            ));
        }
        if !dir.join("src/testing.rs").is_file() && !dir.join("src/testing/mod.rs").is_file() {
            return Err(format!(
                "contract coverage violation: persistent mechanism `{crate_name}` is missing `src/testing.rs` or `src/testing/mod.rs`"
            ));
        }
        if !dir.join("tests/postgres_contracts.rs").is_file() {
            return Err(format!(
                "contract coverage violation: persistent mechanism `{crate_name}` is missing `tests/postgres_contracts.rs`"
            ));
        }
    }
    Ok(())
}

pub fn verify_readme_version_sync(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    let root_pkg = metadata.workspace_package("svrkit")?;
    let readme = fs::read_to_string(root.join("README.md"))
        .map_err(|err| format!("failed to read `README.md`: {err}"))?;
    let first_line = readme.lines().next().unwrap_or("");
    let expected = format!("(`{}`)", root_pkg.version);
    if !first_line.contains(&expected) {
        return Err(format!(
            "README version drift: first line `{first_line}` must contain `{expected}` matching Cargo.toml"
        ));
    }
    Ok(())
}

fn strip_prefix(root: &Path, path: &Path) -> PathBuf {
    if let Ok(rel) = path.strip_prefix(root) {
        return rel.to_path_buf();
    }
    if let (Ok(canon_root), Ok(canon_path)) = (fs::canonicalize(root), fs::canonicalize(path))
        && let Ok(rel) = canon_path.strip_prefix(&canon_root)
    {
        return rel.to_path_buf();
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_meta(json: &str) -> CargoMetadata {
        serde_json::from_str(json).expect("valid cargo metadata fixture")
    }

    #[test]
    fn extract_create_table_tokens_skips_cfg_test_and_captures_sql_tables() {
        let src = r#"
            const DDL: &str = "
                CREATE TABLE IF NOT EXISTS _schema_migrations (v INT);
                CREATE TABLE idempotency_receipts (k TEXT);
            ";
            fn dyn_ddl(q: &str) -> String {
                format!("CREATE TABLE IF NOT EXISTS {q} (id INT);")
            }
            #[cfg(test)]
            mod tests {
                const T: &str = "CREATE TABLE bogus_test_table (id INT);";
            }
        "#;
        let tables = extract_create_table_tokens(Path::new("crates/infra/sqlite/src/x.rs"), src)
            .expect("parse");
        assert_eq!(
            tables,
            vec!["_schema_migrations", "idempotency_receipts", "{q}"]
        );
    }

    #[test]
    fn role_dag_enforces_r1_r4_rules_and_rejects_unlisted_violations() {
        let bad_r1 = parse_meta(
            r#"{
                "workspace_members": ["k", "i"],
                "packages": [
                    {
                        "id": "k", "name": "svrkit-core", "version": "0.4.0",
                        "manifest_path": "crates/kernel/core/Cargo.toml",
                        "metadata": { "svrkit": { "role": "kernel" } },
                        "dependencies": [{ "name": "svrkit-sqlite", "optional": false }]
                    },
                    {
                        "id": "i", "name": "svrkit-sqlite", "version": "0.4.0",
                        "manifest_path": "crates/infra/sqlite/Cargo.toml",
                        "metadata": { "svrkit": { "role": "infra" } },
                        "dependencies": []
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r1)
                .expect_err("R1 must fail")
                .contains("R1 violation")
        );

        let bad_r2 = parse_meta(
            r#"{
                "workspace_members": ["i", "m"],
                "packages": [
                    {
                        "id": "i", "name": "svrkit-sqlite", "version": "0.4.0",
                        "manifest_path": "crates/infra/sqlite/Cargo.toml",
                        "metadata": { "svrkit": { "role": "infra" } },
                        "dependencies": [{ "name": "svrkit-ledger", "optional": true }]
                    },
                    {
                        "id": "m", "name": "svrkit-ledger", "version": "0.4.0",
                        "manifest_path": "crates/mech/ledger/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": []
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r2)
                .expect_err("R2 must fail")
                .contains("R2 violation")
        );

        let bad_r3 = parse_meta(
            r#"{
                "workspace_members": ["i", "m"],
                "packages": [
                    {
                        "id": "i", "name": "svrkit-sqlite", "version": "0.4.0",
                        "manifest_path": "crates/infra/sqlite/Cargo.toml",
                        "metadata": { "svrkit": { "role": "infra" } },
                        "dependencies": []
                    },
                    {
                        "id": "m", "name": "svrkit-ledger", "version": "0.4.0",
                        "manifest_path": "crates/mech/ledger/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": [{ "name": "svrkit-sqlite", "optional": false }]
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r3)
                .expect_err("R3 must fail")
                .contains("R3 violation")
        );

        let bad_r4 = parse_meta(
            r#"{
                "workspace_members": ["m1", "m2"],
                "packages": [
                    {
                        "id": "m1", "name": "svrkit-ledger", "version": "0.4.0",
                        "manifest_path": "crates/mech/ledger/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": [{ "name": "svrkit-payment", "optional": false }]
                    },
                    {
                        "id": "m2", "name": "svrkit-payment", "version": "0.4.0",
                        "manifest_path": "crates/mech/payment/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": []
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r4)
                .expect_err("R4 must fail")
                .contains("R4 violation")
        );

        let good_r6 = parse_meta(
            r#"{
                "workspace_members": ["k", "i", "m", "p"],
                "packages": [
                    {
                        "id": "k", "name": "svrkit-core", "version": "0.6.0",
                        "manifest_path": "crates/kernel/core/Cargo.toml",
                        "metadata": { "svrkit": { "role": "kernel" } },
                        "dependencies": []
                    },
                    {
                        "id": "i", "name": "svrkit-http-client", "version": "0.6.0",
                        "manifest_path": "crates/infra/http-client/Cargo.toml",
                        "metadata": { "svrkit": { "role": "infra" } },
                        "dependencies": []
                    },
                    {
                        "id": "m", "name": "svrkit-payment", "version": "0.6.0",
                        "manifest_path": "crates/mech/payment/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": []
                    },
                    {
                        "id": "p", "name": "svrkit-wechat", "version": "0.6.0",
                        "manifest_path": "crates/providers/wechat/Cargo.toml",
                        "metadata": { "svrkit": { "role": "provider" } },
                        "dependencies": [
                            { "name": "svrkit-core", "optional": false },
                            { "name": "svrkit-http-client", "optional": true },
                            { "name": "svrkit-payment", "optional": true }
                        ]
                    }
                ]
            }"#,
        );
        verify_role_dag(&good_r6).expect("valid R6 provider graph should pass");

        let bad_r6_peer = parse_meta(
            r#"{
                "workspace_members": ["p1", "p2"],
                "packages": [
                    {
                        "id": "p1", "name": "svrkit-wechat", "version": "0.6.0",
                        "manifest_path": "crates/providers/wechat/Cargo.toml",
                        "metadata": { "svrkit": { "role": "provider" } },
                        "dependencies": [{ "name": "svrkit-feishu", "optional": true }]
                    },
                    {
                        "id": "p2", "name": "svrkit-feishu", "version": "0.6.0",
                        "manifest_path": "crates/providers/feishu/Cargo.toml",
                        "metadata": { "svrkit": { "role": "provider" } },
                        "dependencies": []
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r6_peer)
                .expect_err("R6 peer provider edge must fail")
                .contains("R6 violation")
        );

        let bad_r3_provider = parse_meta(
            r#"{
                "workspace_members": ["m", "p"],
                "packages": [
                    {
                        "id": "m", "name": "svrkit-payment", "version": "0.6.0",
                        "manifest_path": "crates/mech/payment/Cargo.toml",
                        "metadata": { "svrkit": { "role": "mechanism" } },
                        "dependencies": [{ "name": "svrkit-wechat", "optional": true }]
                    },
                    {
                        "id": "p", "name": "svrkit-wechat", "version": "0.6.0",
                        "manifest_path": "crates/providers/wechat/Cargo.toml",
                        "metadata": { "svrkit": { "role": "provider" } },
                        "dependencies": []
                    }
                ]
            }"#,
        );
        assert!(
            verify_role_dag(&bad_r3_provider)
                .expect_err("mechanism -> provider must fail")
                .contains("R3 violation")
        );
    }
}
