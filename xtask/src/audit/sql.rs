//! Dual-backend SQL placeholder AST audit ensuring shared `crates/infra/db` and
//! `crates/mech/*/src/sql` queries remain 100% compatible across `sqlx` SQLite and PostgreSQL.
//!
//! Enforced invariants on every SQL string literal in non-test shared SQL modules:
//! 1. No SQLite-only `?` or `?N` positional placeholders outside quoted SQL string literals.
//! 2. Numeric `$N` placeholders must have `N >= 1`, and the first appearance of each distinct
//!    placeholder must form the strictly contiguous ascending sequence `$1, $2, ..., $K` (reusing an
//!    already-introduced `$i` such as `VALUES ($1, $2, $1)` is allowed).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ForeignItem, ImplItem, Item, LitStr, Macro, Stmt, TraitItem};

use crate::audit::common::{
    expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs, is_doc_attr,
    is_test_source_path, item_attrs, path_components, read_source_file, split_crate_src_path,
    stmt_attrs, strip_workspace_prefix, trait_item_attrs,
};

/// Returns `true` for shared dual-backend SQL adapter files subject to `$1..$N` placeholder checks.
///
/// Excludes PostgreSQL-only (`postgres/`), SQLite-only (`sqlite/`), and test source files.
pub fn is_dual_sql_source_path(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    let parts = path_components(rel);
    match split_crate_src_path(&parts) {
        Some(("db", tail)) if parts.get(1) == Some(&"infra") => !matches!(
            tail.first().copied(),
            Some("postgres" | "postgres.rs" | "sqlite" | "sqlite.rs")
        ),
        Some((_, ["sql.rs"])) | Some((_, ["sql", ..])) if parts.get(1) == Some(&"mech") => true,
        _ => false,
    }
}

pub fn verify_dual_sql_placeholders(root: &Path, files: &[PathBuf]) -> Result<usize, String> {
    let mut scanned = 0usize;
    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if !is_dual_sql_source_path(&rel) {
            continue;
        }
        scanned += 1;
        let src = read_source_file(path, &rel)?;
        audit_dual_sql_placeholders_source(&rel, &src)?;
    }
    if scanned == 0 {
        return Err("dual-SQL placeholder audit matched 0 shared SQL source files".to_owned());
    }
    Ok(scanned)
}

pub fn audit_dual_sql_placeholders_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = DualSqlVisitor {
        rel,
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

struct DualSqlVisitor<'a> {
    rel: &'a Path,
    violation: Option<String>,
}

impl DualSqlVisitor<'_> {
    fn check_literal(&mut self, value: &str) {
        if self.violation.is_some() {
            return;
        }
        if !looks_like_sql_dml(value) {
            return;
        }
        if let Err(reason) = validate_sql_placeholders(value) {
            let preview = value
                .split_whitespace()
                .take(12)
                .collect::<Vec<_>>()
                .join(" ");
            self.violation = Some(format!(
                "dual-SQL placeholder violation in `{}`: {reason} (sql: `{preview}`)",
                self.rel.display()
            ));
        }
    }

    fn scan_tokens(&mut self, tokens: TokenStream) {
        for tt in tokens {
            if self.violation.is_some() {
                break;
            }
            match tt {
                TokenTree::Group(group) => self.scan_tokens(group.stream()),
                TokenTree::Literal(lit) => {
                    if let Ok(lit_str) =
                        syn::parse2::<LitStr>(TokenStream::from(TokenTree::Literal(lit)))
                    {
                        self.check_literal(&lit_str.value());
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for DualSqlVisitor<'_> {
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
        self.check_literal(&node.value());
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.scan_tokens(node.tokens.clone());
    }
}

fn looks_like_sql_dml(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    let Some(first_word) = trimmed.split_whitespace().next() else {
        return false;
    };
    let upper = first_word.to_ascii_uppercase();
    if !matches!(
        upper.as_str(),
        "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "WITH"
    ) {
        return false;
    }
    // Require a second SQL keyword or clause marker so natural-language error messages
    // starting with "Select ..." or "Delete ..." are not misclassified.
    let upper_all = trimmed.to_ascii_uppercase();
    upper_all.contains(" FROM ")
        || upper_all.contains(" INTO ")
        || upper_all.contains(" SET ")
        || upper_all.contains(" WHERE ")
        || upper_all.contains(" VALUES")
}

/// Validates SQL placeholder ordering in `sql`.
pub fn validate_sql_placeholders(sql: &str) -> Result<(), String> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_line_comment = false;
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    let mut next_expected: u32 = 1;

    while let Some(&b) = bytes.get(i) {
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_single_quote {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if in_double_quote {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_double_quote = false;
            }
            i += 1;
            continue;
        }

        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single_quote = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double_quote = true;
            i += 1;
            continue;
        }

        if b == b'?' {
            return Err(
                "found SQLite-only `?` / `?N` placeholder; use `$1..$N` placeholders for SQLite + PostgreSQL portability".to_owned(),
            );
        }

        if b == b'$' {
            let start = i + 1;
            let mut end = start;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            if end > start {
                let digits = sql
                    .get(start..end)
                    .ok_or_else(|| "invalid UTF-8 slice for SQL placeholder".to_owned())?;
                let num: u32 = digits
                    .parse()
                    .map_err(|_| format!("invalid SQL placeholder `${digits}`"))?;
                if num == 0 {
                    return Err(
                        "SQL placeholder `$0` is invalid; placeholders start at `$1`".to_owned(),
                    );
                }
                if !seen.contains(&num) {
                    if num != next_expected {
                        return Err(format!(
                            "out-of-order or gapped SQL placeholder `${num}` (expected `${next_expected}` on first appearance)"
                        ));
                    }
                    seen.insert(num);
                    next_expected = next_expected.saturating_add(1);
                }
                i = end;
                continue;
            }
        }

        i += 1;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_matcher_scopes_shared_sql_and_excludes_backend_specific_modules() {
        assert!(is_dual_sql_source_path(Path::new(
            "crates/infra/db/src/idempotency.rs"
        )));
        assert!(is_dual_sql_source_path(Path::new(
            "crates/infra/db/src/outbox.rs"
        )));
        assert!(is_dual_sql_source_path(Path::new(
            "crates/mech/iam/src/sql/identity.rs"
        )));
        assert!(is_dual_sql_source_path(Path::new(
            "crates/mech/workflow/src/sql.rs"
        )));

        assert!(!is_dual_sql_source_path(Path::new(
            "crates/infra/db/src/postgres/pool.rs"
        )));
        assert!(!is_dual_sql_source_path(Path::new(
            "crates/infra/db/src/sqlite/pool.rs"
        )));
        assert!(!is_dual_sql_source_path(Path::new(
            "crates/mech/iam/src/sql/tests.rs"
        )));
        assert!(!is_dual_sql_source_path(Path::new(
            "crates/mech/iam/src/engine.rs"
        )));
    }

    #[test]
    fn placeholder_validator_accepts_ascending_and_reused_and_rejects_bad_order_or_qmark() {
        assert!(
            validate_sql_placeholders(
                "INSERT INTO t (a, b, c) VALUES ($1, $2, $1) ON CONFLICT (a) DO UPDATE SET b = $3"
            )
            .is_ok()
        );
        // Question mark inside SQL string literal is ignored.
        assert!(
            validate_sql_placeholders("SELECT id FROM t WHERE note = 'why?' AND id = $1").is_ok()
        );
        // Reject `?` / `?1`
        assert!(
            validate_sql_placeholders("SELECT id FROM t WHERE id = ?1")
                .expect_err("must reject ?1")
                .contains("SQLite-only")
        );
        // Reject out-of-order first appearance `$2` before `$1`
        assert!(
            validate_sql_placeholders("SELECT id FROM t WHERE a = $2 AND b = $1")
                .expect_err("must reject $2 before $1")
                .contains("expected `$1`")
        );
        // Reject skipped placeholder `$1, $3`
        assert!(
            validate_sql_placeholders("INSERT INTO t (a, b) VALUES ($1, $3)")
                .expect_err("must reject gap")
                .contains("expected `$2`")
        );
        // Reject `$0`
        assert!(
            validate_sql_placeholders("SELECT id FROM t WHERE id = $0")
                .expect_err("must reject $0")
                .contains("$0")
        );
    }

    #[test]
    fn ast_audit_skips_cfg_test_and_non_sql_strings() {
        let src = r#"
            pub const MSG: &str = "Select a valid item? $2";
            pub const SQL_OK: &str = "SELECT id FROM items WHERE tenant = $1 AND id = $2";
            #[cfg(test)]
            mod tests {
                const BAD_IN_TEST: &str = "SELECT id FROM items WHERE id = ?1";
            }
        "#;
        assert!(
            audit_dual_sql_placeholders_source(Path::new("crates/mech/x/src/sql/store.rs"), src)
                .is_ok()
        );

        let bad_src = r#"
            pub const SQL_BAD: &str = "UPDATE items SET title = $2 WHERE id = $1";
        "#;
        assert!(
            audit_dual_sql_placeholders_source(
                Path::new("crates/mech/x/src/sql/store.rs"),
                bad_src
            )
            .expect_err("must reject out-of-order placeholders")
            .contains("dual-SQL placeholder violation")
        );
    }
}
