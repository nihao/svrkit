//! Structural boundary audits:
//! - Core protocol-purity (`crates/kernel/core` must not publicly expose HTTP/Problem/SQLSTATE/mismatch policies)
//! - Database HTTP-policy isolation (`crates/infra/{sqlite,postgres}` and mech SQL adapters)
//! - Root prelude symbol budget (`src/prelude.rs` <= 15 exported names, no glob re-exports)
//! - Production SLOC budget (<= 1,400 production SLOC per file)

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{Ident, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, Field, ForeignItem, ImplItem, ImplItemConst, ImplItemFn, ImplItemType,
    Item, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemMod, ItemStatic, ItemStruct, ItemTrait,
    ItemTraitAlias, ItemType, ItemUnion, ItemUse, Macro, Path as SynPath, Stmt, TraitItem, UseTree,
    Variant,
};

use crate::audit::common::{
    audit_matching_sources, expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs,
    is_colon, is_doc_attr, is_joint_colon, is_public, is_test_source_path, item_attrs,
    path_components, read_source_file, skip_cfg_test_and_doc, split_crate_src_path, stmt_attrs,
    trait_item_attrs,
};

pub const MAX_PRELUDE_SYMBOLS: usize = 15;
pub const MAX_PRODUCTION_RS_SLOC: usize = 1_400;

/// Protocol-specific symbols that `crates/kernel/core` must never expose publicly.
const FORBIDDEN_CORE_PUBLIC_SYMBOLS: &[&str] = &[
    "status_code",
    "kind_status_code",
    "resolve_status_code",
    "with_status_override",
    "with_problem_type",
    "ProblemDetails",
    "ProblemPolicy",
    "ProblemAlias",
    "ProblemInvalidParam",
    "ProblemLegacyMirror",
    "ProblemRenderOptions",
    "render_problem",
    "render_problem_with_options",
    "sanitize_server_problem_fields",
    "TraceIds",
    "IdempotencyMismatchPolicy",
    "classify_http_status",
    "is_transient_http_status",
    "classify_sqlstate",
    "classify_sqlstate_in_phase",
    "WebOrigin",
    "OriginTlsPolicy",
    "OriginValidationError",
    "EntityTag",
];

const FORBIDDEN_DB_HTTP_CRATES: &[&str] = &["svrkit_http", "svrkit_axum", "axum"];

const FORBIDDEN_DB_HTTP_IDENTS: &[&str] = &[
    "IdempotencyMismatchPolicy",
    "Conflict409",
    "Rejected422",
    "with_mismatch_policy",
    "mismatch_policy",
    "ProblemDetails",
    "ProblemPolicy",
    "ProblemRenderOptions",
    "render_problem",
];

pub fn verify_core_protocol_purity(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "core protocol-purity audit",
        root,
        files,
        is_core_crate_source_path,
        audit_core_protocol_purity_source,
        read_source_file,
    )
}

pub fn verify_db_http_isolation(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "DB HTTP-isolation audit",
        root,
        files,
        is_db_adapter_source_path,
        audit_db_http_isolation_source,
        read_source_file,
    )
}

pub fn verify_prelude_budget(root: &Path) -> Result<(), String> {
    let rel = Path::new("src/prelude.rs");
    let raw = read_source_file(&root.join(rel), rel)?;
    audit_prelude_budget_source(rel, &raw)?;
    Ok(())
}

pub fn verify_production_sloc_budget(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "production SLOC ratchet audit",
        root,
        files,
        |rel| !is_test_source_path(rel),
        |rel, src| audit_production_sloc_source(rel, src).map(|_| ()),
        read_source_file,
    )
}

pub fn is_core_crate_source_path(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    let parts = path_components(rel);
    matches!(split_crate_src_path(&parts), Some(("core", _)))
}

pub fn is_db_adapter_source_path(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    let parts = path_components(rel);
    match split_crate_src_path(&parts) {
        Some(("sqlite" | "postgres", _)) => true,
        Some((_, ["sqlite.rs" | "postgres.rs"])) | Some((_, ["sqlite" | "postgres", ..]))
            if parts.get(1) == Some(&"mech") =>
        {
            true
        }
        _ => false,
    }
}

pub fn audit_core_protocol_purity_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = CoreProtocolPurityVisitor {
        rel,
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub fn audit_db_http_isolation_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = DbHttpIsolationVisitor {
        rel,
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub fn audit_prelude_budget_source(rel: &Path, src: &str) -> Result<usize, String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(0);
    }

    let mut exported = BTreeSet::new();
    for item in &file.items {
        if has_cfg_test(item_attrs(item)) {
            continue;
        }
        match item {
            Item::Use(item_use) if is_public(&item_use.vis) => {
                collect_prelude_use_exports(rel, None, &item_use.tree, &mut exported)?;
            }
            Item::Struct(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Enum(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Trait(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::TraitAlias(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Type(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Fn(i) if is_public(&i.vis) => {
                exported.insert(i.sig.ident.to_string());
            }
            Item::Const(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Static(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Mod(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            Item::Union(i) if is_public(&i.vis) => {
                exported.insert(i.ident.to_string());
            }
            _ => {}
        }
    }

    if exported.len() > MAX_PRELUDE_SYMBOLS {
        let names: Vec<&str> = exported.iter().map(String::as_str).collect();
        return Err(format!(
            "prelude budget violation in `{}`: exports {} symbols (max {MAX_PRELUDE_SYMBOLS}): [{}]",
            rel.display(),
            exported.len(),
            names.join(", ")
        ));
    }

    Ok(exported.len())
}

fn collect_prelude_use_exports(
    rel: &Path,
    parent: Option<&str>,
    tree: &UseTree,
    exported: &mut BTreeSet<String>,
) -> Result<(), String> {
    match tree {
        UseTree::Path(p) => {
            let seg = p.ident.to_string();
            collect_prelude_use_exports(rel, Some(&seg), &p.tree, exported)
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            if name == "self" {
                if let Some(parent_name) = parent {
                    exported.insert(parent_name.to_owned());
                }
            } else {
                exported.insert(name);
            }
            Ok(())
        }
        UseTree::Rename(r) => {
            let alias = r.rename.to_string();
            if alias == "_" {
                exported.insert(format!("_({})", r.ident));
            } else {
                exported.insert(alias);
            }
            Ok(())
        }
        UseTree::Glob(_) => Err(format!(
            "prelude budget violation in `{}`: glob `pub use ...::*` is forbidden in root prelude",
            rel.display()
        )),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_prelude_use_exports(rel, parent, item, exported)?;
            }
            Ok(())
        }
    }
}

pub fn audit_production_sloc_source(rel: &Path, src: &str) -> Result<usize, String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(0);
    }
    let sloc = crate::sloc::count_production_rs_sloc(src);
    if sloc > MAX_PRODUCTION_RS_SLOC {
        return Err(format!(
            "production SLOC budget violation in `{}`: {sloc} SLOC exceeds maximum {MAX_PRODUCTION_RS_SLOC} (split along cohesive sub-responsibilities)",
            rel.display()
        ));
    }
    Ok(sloc)
}

// ---------- Core protocol-purity AST visitor ----------

struct CoreProtocolPurityVisitor<'a> {
    rel: &'a Path,
    violation: Option<String>,
}

impl CoreProtocolPurityVisitor<'_> {
    fn check_public_symbol(&mut self, kind: &str, name: &str) {
        if self.violation.is_some() {
            return;
        }
        let is_sqlstate = name.to_ascii_lowercase().contains("sqlstate");
        if is_sqlstate || FORBIDDEN_CORE_PUBLIC_SYMBOLS.contains(&name) {
            self.violation = Some(format!(
                "core protocol-purity violation in `{}`: `svrkit-core` must not publicly expose protocol-specific {kind} `{name}`",
                self.rel.display()
            ));
        }
    }

    fn check_pub_use_tree(&mut self, tree: &UseTree) {
        if self.violation.is_some() {
            return;
        }
        match tree {
            UseTree::Path(p) => {
                let seg = p.ident.to_string();
                self.check_public_symbol("re-export path", &seg);
                self.check_pub_use_tree(&p.tree);
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                self.check_public_symbol("re-export", &name);
            }
            UseTree::Rename(r) => {
                let original = r.ident.to_string();
                let alias = r.rename.to_string();
                self.check_public_symbol("re-export", &original);
                self.check_public_symbol("re-export alias", &alias);
            }
            UseTree::Glob(_) => {}
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_pub_use_tree(item);
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for CoreProtocolPurityVisitor<'_> {
    skip_cfg_test_and_doc!();

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if is_public(&node.vis) {
            self.check_pub_use_tree(&node.tree);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if is_public(&node.vis) {
            let name = node.ident.to_string();
            self.check_public_symbol("struct", &name);
            for field in &node.fields {
                if !has_cfg_test(&field.attrs)
                    && is_public(&field.vis)
                    && let Some(ident) = &field.ident
                {
                    self.check_public_symbol("struct field", &ident.to_string());
                }
            }
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        if is_public(&node.vis) {
            let name = node.ident.to_string();
            self.check_public_symbol("union", &name);
            for field in &node.fields.named {
                if !has_cfg_test(&field.attrs)
                    && is_public(&field.vis)
                    && let Some(ident) = &field.ident
                {
                    self.check_public_symbol("union field", &ident.to_string());
                }
            }
        }
        visit::visit_item_union(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if is_public(&node.vis) {
            self.check_public_symbol("enum", &node.ident.to_string());
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if is_public(&node.vis) {
            self.check_public_symbol("trait", &node.ident.to_string());
            for item in &node.items {
                if has_cfg_test(trait_item_attrs(item)) {
                    continue;
                }
                match item {
                    TraitItem::Fn(f) => {
                        self.check_public_symbol("trait method", &f.sig.ident.to_string());
                    }
                    TraitItem::Const(c) => {
                        self.check_public_symbol("trait const", &c.ident.to_string());
                    }
                    TraitItem::Type(t) => {
                        self.check_public_symbol("trait type", &t.ident.to_string());
                    }
                    _ => {}
                }
            }
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        if is_public(&node.vis) {
            self.check_public_symbol("trait alias", &node.ident.to_string());
        }
        visit::visit_item_trait_alias(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if is_public(&node.vis) {
            self.check_public_symbol("type alias", &node.ident.to_string());
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_public(&node.vis) {
            self.check_public_symbol("function", &node.sig.ident.to_string());
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if is_public(&node.vis) {
            self.check_public_symbol("const", &node.ident.to_string());
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if is_public(&node.vis) {
            self.check_public_symbol("static", &node.ident.to_string());
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_public(&node.vis) {
            self.check_public_symbol("module", &node.ident.to_string());
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_public(&node.vis) {
            self.check_public_symbol("method", &node.sig.ident.to_string());
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_impl_item_const(&mut self, node: &'ast ImplItemConst) {
        if is_public(&node.vis) {
            self.check_public_symbol("associated const", &node.ident.to_string());
        }
        visit::visit_impl_item_const(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &'ast ImplItemType) {
        if is_public(&node.vis) {
            self.check_public_symbol("associated type", &node.ident.to_string());
        }
        visit::visit_impl_item_type(self, node);
    }
}

// ---------- Database HTTP-policy isolation AST visitor ----------

struct DbHttpIsolationVisitor<'a> {
    rel: &'a Path,
    violation: Option<String>,
}

impl DbHttpIsolationVisitor<'_> {
    fn fail(&mut self, detail: impl std::fmt::Display) {
        if self.violation.is_none() {
            self.violation = Some(format!(
                "DB HTTP-isolation violation in `{}`: {detail}",
                self.rel.display()
            ));
        }
    }

    fn check_ident_str(&mut self, name: &str) {
        if self.violation.is_some() {
            return;
        }
        if FORBIDDEN_DB_HTTP_IDENTS.contains(&name) {
            self.fail(format!(
                "database adapter must not reference HTTP/mismatch policy symbol `{name}`"
            ));
        }
    }

    fn check_crate_segments(&mut self, segs: &[String], allow_single_crate: bool) {
        if self.violation.is_some() {
            return;
        }
        let Some(first) = segs.first().map(String::as_str) else {
            return;
        };
        if (allow_single_crate || segs.len() >= 2) && FORBIDDEN_DB_HTTP_CRATES.contains(&first) {
            self.fail(format!(
                "database adapter must not reference HTTP crate `{}`",
                segs.join("::")
            ));
        }
    }

    fn check_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        if self.violation.is_some() {
            return;
        }
        match tree {
            UseTree::Path(p) => {
                let seg = p.ident.to_string();
                self.check_ident_str(&seg);
                prefix.push(seg);
                self.check_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                self.check_ident_str(&name);
                prefix.push(name);
                self.check_crate_segments(prefix, true);
                prefix.pop();
            }
            UseTree::Rename(r) => {
                let original = r.ident.to_string();
                let alias = r.rename.to_string();
                self.check_ident_str(&original);
                self.check_ident_str(&alias);
                prefix.push(original);
                self.check_crate_segments(prefix, true);
                prefix.pop();
            }
            UseTree::Glob(_) => {
                self.check_crate_segments(prefix, true);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(prefix, item);
                }
            }
        }
    }

    fn scan_token_stream(&mut self, tokens: TokenStream) {
        let items: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0;
        while let Some(tok) = items.get(i) {
            if self.violation.is_some() {
                break;
            }
            match tok {
                TokenTree::Group(group) => {
                    self.scan_token_stream(group.stream());
                    i += 1;
                }
                TokenTree::Ident(ident) => {
                    let leading_colon = i >= 2
                        && items.get(i - 2).is_some_and(is_joint_colon)
                        && items.get(i - 1).is_some_and(is_colon);
                    let first = ident.to_string();
                    self.check_ident_str(&first);
                    let mut chain = vec![first];
                    i += 1;
                    while let (Some(c1), Some(c2), Some(TokenTree::Ident(next))) =
                        (items.get(i), items.get(i + 1), items.get(i + 2))
                        && is_joint_colon(c1)
                        && is_colon(c2)
                    {
                        let seg = next.to_string();
                        self.check_ident_str(&seg);
                        chain.push(seg);
                        i += 3;
                    }
                    self.check_crate_segments(&chain, leading_colon);
                }
                _ => {
                    i += 1;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for DbHttpIsolationVisitor<'_> {
    skip_cfg_test_and_doc!();

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let name = node.ident.to_string();
        if FORBIDDEN_DB_HTTP_CRATES.contains(&name.as_str()) {
            self.fail(format!(
                "database adapter must not declare `extern crate {name}`"
            ));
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

    fn visit_path(&mut self, node: &'ast SynPath) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_crate_segments(&segs, node.leading_colon.is_some());
        for seg in &segs {
            self.check_ident_str(seg);
        }
        visit::visit_path(self, node);
    }

    fn visit_ident(&mut self, node: &'ast Ident) {
        self.check_ident_str(&node.to_string());
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_path(&node.path);
        self.scan_token_stream(node.tokens.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_matchers_cover_core_and_db_adapters() {
        assert!(is_core_crate_source_path(Path::new(
            "crates/kernel/core/src/error.rs"
        )));
        for non_core in [
            "crates/kernel/core/tests/error.rs",
            "crates/mech/iam/src/lib.rs",
            "src/lib.rs",
        ] {
            assert!(!is_core_crate_source_path(Path::new(non_core)));
        }

        for db_path in [
            "crates/infra/sqlite/src/idempotency.rs",
            "crates/infra/postgres/src/pool.rs",
            "crates/mech/workflow/src/sqlite.rs",
            "crates/mech/workflow/src/postgres.rs",
            "crates/mech/ledger/src/sqlite/store.rs",
            "crates/mech/payment/src/postgres/ddl.rs",
        ] {
            assert!(is_db_adapter_source_path(Path::new(db_path)));
        }
        for non_db in [
            "crates/mech/payment/src/intent.rs",
            "crates/mech/workflow/src/fsm.rs",
            "crates/infra/postgres/tests/postgres.rs",
        ] {
            assert!(!is_db_adapter_source_path(Path::new(non_db)));
        }
    }

    #[test]
    fn core_protocol_purity_allows_clean_core_and_rejects_protocol_leaks() {
        let clean = r#"
            //! Docs may explain ProblemDetails, status_code, SQLSTATE, and IdempotencyMismatchPolicy.
            pub enum ErrorKind { BadRequest, Internal }
            pub struct ApplicationError { kind: ErrorKind }
            impl ApplicationError { pub fn kind(&self) -> ErrorKind { self.kind } }
            fn internal_helper() -> &'static str { "status_code ProblemDetails SQLSTATE" }
            #[cfg(test)]
            mod tests { pub struct ProblemDetails; }
        "#;
        assert!(
            audit_core_protocol_purity_source(Path::new("crates/kernel/core/src/error.rs"), clean)
                .is_ok()
        );

        for leak in [
            "impl ApplicationError { pub fn status_code(&self) -> u16 { 500 } }",
            "impl ApplicationError { pub fn with_status_override(self, _s: u16) -> Self { self } }",
            "pub struct ProblemDetails { pub status: u16 }",
            "pub enum IdempotencyMismatchPolicy { Conflict409, Rejected422 }",
            "pub fn classify_sqlstate(_code: &str) {}",
            "pub fn classify_pg_sqlstate(_code: &str) {}",
            "pub struct SqlStateCode;",
            "pub use crate::internal::ProblemDetails;",
            "pub use crate::internal::foo as with_status_override;",
            "pub fn classify_http_status(_s: u16) {}",
            "pub struct Wrapper { pub status_code: u16 }",
            "pub trait ErrorExt { fn status_code(&self) -> u16; }",
        ] {
            assert!(
                audit_core_protocol_purity_source(
                    Path::new("crates/kernel/core/src/error.rs"),
                    leak
                )
                .is_err(),
                "expected core protocol-purity violation for `{leak}`"
            );
        }
    }

    #[test]
    fn db_http_isolation_allows_pure_db_outcomes_and_rejects_http_mismatch_policy() {
        let clean = r#"
            //! Callers in HTTP layer map IdempotencyOutcome::Mismatch via IdempotencyMismatchPolicy.
            use svrkit_core::{IdempotencyKey, IdempotencyOutcome};
            pub enum StoreError { Conflict }
            pub fn describe() -> &'static str { "map conflict in handler" }
            #[cfg(test)]
            mod tests { use svrkit_http::IdempotencyMismatchPolicy; }
        "#;
        assert!(
            audit_db_http_isolation_source(
                Path::new("crates/infra/sqlite/src/idempotency.rs"),
                clean
            )
            .is_ok()
        );

        for leak in [
            "use svrkit_http::IdempotencyMismatchPolicy;",
            "use svrkit_core::IdempotencyMismatchPolicy;",
            "use svrkit_axum::response::ApiError;",
            "extern crate axum;",
            "pub struct Spec { pub mismatch_policy: u16 }",
            "impl Spec { pub fn with_mismatch_policy(self) -> Self { self } }",
            "pub fn map() { let _ = Conflict409; }",
            "pub fn map() { let _ = Rejected422; }",
            "pub fn map() { let _ = svrkit_http::problem::render_problem; }",
            "pub fn macro_leak() -> String { format!(\"{:?}\", IdempotencyMismatchPolicy::Conflict409) }",
        ] {
            assert!(
                audit_db_http_isolation_source(
                    Path::new("crates/infra/postgres/src/idempotency.rs"),
                    leak
                )
                .is_err(),
                "expected DB HTTP-isolation violation for `{leak}`"
            );
        }
    }

    #[test]
    fn prelude_budget_enforces_max_15_symbols_and_forbids_globs() {
        let exact_15 = r#"
            use std::fmt;
            pub(crate) use crate::InternalOnly;
            pub use crate::{A, B, C, D, E, F, G, H, I, J};
            #[cfg(feature = "axum")]
            pub use crate::{K, L, M};
            #[cfg(feature = "server")]
            pub use crate::nested::{self, N as AliasN};
            #[cfg(test)]
            mod tests { pub use crate::{T1, T2, T3, T4, T5}; }
        "#;
        assert_eq!(
            audit_prelude_budget_source(Path::new("src/prelude.rs"), exact_15)
                .expect("15 exported symbols should pass"),
            15
        );

        let over_16 = "pub use crate::{A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P};";
        assert!(audit_prelude_budget_source(Path::new("src/prelude.rs"), over_16).is_err());

        let glob = "pub use crate::core::*;";
        assert!(audit_prelude_budget_source(Path::new("src/prelude.rs"), glob).is_err());
    }

    #[test]
    fn production_sloc_audit_enforces_ratchet() {
        let sample = r#"
            //! Module doc comment
            pub const URL: &str = "https://example.com//not-a-comment";
            pub struct S { pub x: u32 }
            pub fn f() -> u32 { 1 }
            #[cfg(test)]
            mod tests { #[test] fn t() {} }
        "#;
        assert_eq!(
            audit_production_sloc_source(Path::new("crates/kernel/core/src/lib.rs"), sample)
                .unwrap(),
            3
        );

        let over = (0..=MAX_PRODUCTION_RS_SLOC)
            .map(|i| format!("pub const C_{i}: usize = {i};"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            audit_production_sloc_source(Path::new("crates/kernel/core/src/over.rs"), &over)
                .is_err()
        );
    }
}
