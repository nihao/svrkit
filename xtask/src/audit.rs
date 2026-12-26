//! AST-based source audits powered by `syn` 2 (`full` + `visit`):
//! - `SK-AR-02`: pure-core & pure-protocol zero side effects (`core`, `auth`, `http`, pure parsers/codecs)
//! - Core protocol-purity boundary (`crates/base/core` must not publicly expose HTTP/Problem/SQLSTATE/mismatch policies)
//! - Database HTTP-policy isolation (`crates/storage/sqlite` and `crates/storage/postgres` must not introduce HTTP/mismatch policies)
//! - Root prelude symbol budget (`src/prelude.rs` <= 15 exported names, no glob re-exports)
//! - `SK-AR-07`: library production product-neutrality
//!
//! All production audits skip `#[cfg(test)]` items/files, comments, and `#[doc = ...]` doc comments.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use proc_macro2::{Ident, Spacing, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, ExprPath, Field, ForeignItem, ImplItem, ImplItemConst, ImplItemFn,
    ImplItemType, Item, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemMod, ItemStatic,
    ItemStruct, ItemTrait, ItemTraitAlias, ItemType, ItemUnion, ItemUse, Lit, LitByteStr, LitCStr,
    LitStr, Macro, Meta, MetaList, Path as SynPath, Stmt, Token, TraitItem, Type, UseTree, Variant,
    Visibility,
};

use crate::dag::CargoMetadata;

pub const MAX_PRELUDE_SYMBOLS: usize = 15;
pub const MAX_PRODUCTION_RS_SLOC: usize = 1_400;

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

const FORBIDDEN_PRODUCT_WORDS: &[&str] = &["sport", "bytron", "tproject"];

/// Protocol-specific symbols that `crates/base/core` must never expose publicly.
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

pub fn verify_pure_core_sources(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "SK-AR-02 pure-core audit",
        root,
        files,
        is_pure_core_source_path,
        audit_pure_core_source,
        read_source_file,
    )
}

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

pub fn verify_product_neutrality(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "SK-AR-07 product-neutrality audit",
        root,
        files,
        |rel| !is_test_source_path(rel),
        audit_product_neutrality_source,
        read_source_file,
    )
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

fn audit_matching_sources<M, A, R>(
    label: &str,
    root: &Path,
    files: &[PathBuf],
    matches_path: M,
    audit_src: A,
    mut read_src: R,
) -> Result<(), String>
where
    M: Fn(&Path) -> bool,
    A: Fn(&Path, &str) -> Result<(), String>,
    R: FnMut(&Path, &Path) -> Result<String, String>,
{
    let mut scanned = 0usize;
    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if !matches_path(&rel) {
            continue;
        }
        scanned += 1;
        let raw = read_src(path, &rel)?;
        audit_src(&rel, &raw)?;
    }
    if scanned == 0 {
        return Err(format!(
            "{label} matched 0 library source files under `{}`",
            root.display()
        ));
    }
    Ok(())
}

fn read_source_file(path: &Path, rel: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed to read `{}`: {err}", rel.display()))
}

pub fn is_test_source_path(rel: &Path) -> bool {
    if rel
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == "tests"))
    {
        return true;
    }
    rel.file_stem().and_then(|s| s.to_str()).is_some_and(|s| {
        matches!(s, "tests" | "test") || s.ends_with("_test") || s.ends_with("_tests")
    })
}

fn path_components(rel: &Path) -> Vec<&str> {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect()
}

fn strip_workspace_prefix(root: &Path, path: &Path) -> PathBuf {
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

/// Extracts `(crate_dir, src_rel)` from any `crates/.../<crate>/src/<src_rel...>` path.
fn split_crate_src_path<'a>(parts: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
    if parts.first() != Some(&"crates") {
        return None;
    }
    let src_idx = parts
        .iter()
        .enumerate()
        .skip(2)
        .find_map(|(idx, &seg)| (seg == "src").then_some(idx))?;
    let src_rel = parts.get(src_idx + 1..)?;
    let crate_dir = *parts.get(src_idx.checked_sub(1)?)?;
    (!src_rel.is_empty()).then_some((crate_dir, src_rel))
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

pub fn is_pure_core_source_path(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    let parts = path_components(rel);

    if let Some((crate_dir, src_rel)) = split_crate_src_path(&parts) {
        match (crate_dir, src_rel) {
            ("core" | "http", _)
            | ("config", ["template.rs"])
            | ("http-client", ["url.rs" | "retry.rs"])
            | ("llm", ["chat.rs" | "sse.rs"])
            | ("postgres", ["sqlstate.rs"])
            | (
                _,
                ["protocol", ..]
                | ["protocol.rs"]
                | ["proto", ..]
                | ["proto.rs"]
                | ["port.rs"]
                | ["engine.rs"]
                | ["pure", ..]
                | ["pure.rs"]
                | ["model", ..]
                | ["model.rs"],
            ) => return true,
            _ => {}
        }
        if src_rel
            .iter()
            .take(src_rel.len().saturating_sub(1))
            .any(|&seg| matches!(seg, "protocol" | "proto" | "pure" | "model"))
        {
            return true;
        }
    }

    matches!(
        rel.file_name().and_then(|n| n.to_str()),
        Some("pure.rs" | "model.rs" | "port.rs" | "engine.rs")
    )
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

pub fn audit_product_neutrality_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = ProductNeutralityVisitor {
        rel,
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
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

pub fn collect_library_rs_files(
    root: &Path,
    metadata: &CargoMetadata,
) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut audited_members = 0usize;
    for pkg in metadata.workspace_packages() {
        if matches!(pkg.name.as_str(), "xtask" | "svrkit-compat") {
            continue;
        }
        let lib_targets: Vec<_> = pkg
            .targets
            .iter()
            .filter(|t| t.has_kind("lib") || t.has_kind("rlib"))
            .collect();
        if lib_targets.is_empty() {
            return Err(format!(
                "workspace package `{}` has no library target to audit",
                pkg.name
            ));
        }
        let mut src_roots = BTreeSet::new();
        for target in lib_targets {
            if !target.src_path.as_os_str().is_empty()
                && let Some(parent) = root.join(&target.src_path).parent()
            {
                src_roots.insert(parent.to_path_buf());
            }
        }
        if src_roots.is_empty()
            && !pkg.manifest_path.as_os_str().is_empty()
            && let Some(parent) = root.join(&pkg.manifest_path).parent()
        {
            src_roots.insert(parent.join("src"));
        }
        let before = files.len();
        for src_root in src_roots {
            if src_root.is_dir() {
                collect_rs_recursive(&src_root, &mut files)?;
            }
        }
        if files.len() == before {
            return Err(format!(
                "workspace library package `{}` has no auditable `.rs` sources",
                pkg.name
            ));
        }
        audited_members += 1;
    }
    if audited_members == 0 {
        return Err("cargo metadata yielded 0 auditable workspace library members".to_owned());
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn collect_rs_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to inspect `{}` entry: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

// ---------- Shared AST attribute & visibility helpers ----------

fn is_public(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

pub(crate) fn is_doc_attr(attr: &Attribute) -> bool {
    attr.path().is_ident("doc")
}

pub(crate) fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_cfg_test_attr)
}

fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    let Ok(metas) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return false;
    };
    metas.len() == 1 && metas.first().is_some_and(meta_requires_test)
}

fn meta_requires_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|nested| nested.iter().any(meta_requires_test)),
        Meta::List(list) if list.path.is_ident("any") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|nested| !nested.is_empty() && nested.iter().all(meta_requires_test)),
        Meta::List(list) if list.path.is_ident("not") => false,
        _ => false,
    }
}

pub(crate) fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

pub(crate) fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(crate) fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(crate) fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(crate) fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Item(i) => item_attrs(i),
        Stmt::Expr(e, _) => expr_attrs(e),
        Stmt::Macro(m) => &m.attrs,
    }
}

pub(crate) fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

fn is_colon(tt: &TokenTree) -> bool {
    matches!(tt, TokenTree::Punct(p) if p.as_char() == ':')
}

fn is_joint_colon(tt: &TokenTree) -> bool {
    matches!(tt, TokenTree::Punct(p) if p.as_char() == ':' && p.spacing() == Spacing::Joint)
}

macro_rules! skip_cfg_test_and_doc {
    () => {
        fn visit_item(&mut self, node: &'ast Item) {
            if self.violation.is_none() && !has_cfg_test(item_attrs(node)) {
                visit::visit_item(self, node);
            }
        }

        fn visit_impl_item(&mut self, node: &'ast ImplItem) {
            if self.violation.is_none() && !has_cfg_test(impl_item_attrs(node)) {
                visit::visit_impl_item(self, node);
            }
        }

        fn visit_trait_item(&mut self, node: &'ast TraitItem) {
            if self.violation.is_none() && !has_cfg_test(trait_item_attrs(node)) {
                visit::visit_trait_item(self, node);
            }
        }

        fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
            if self.violation.is_none() && !has_cfg_test(foreign_item_attrs(node)) {
                visit::visit_foreign_item(self, node);
            }
        }

        fn visit_stmt(&mut self, node: &'ast Stmt) {
            if self.violation.is_none() && !has_cfg_test(stmt_attrs(node)) {
                visit::visit_stmt(self, node);
            }
        }

        fn visit_expr(&mut self, node: &'ast Expr) {
            if self.violation.is_none() && !has_cfg_test(expr_attrs(node)) {
                visit::visit_expr(self, node);
            }
        }

        fn visit_field(&mut self, node: &'ast Field) {
            if self.violation.is_none() && !has_cfg_test(&node.attrs) {
                visit::visit_field(self, node);
            }
        }

        fn visit_variant(&mut self, node: &'ast Variant) {
            if self.violation.is_none() && !has_cfg_test(&node.attrs) {
                visit::visit_variant(self, node);
            }
        }

        fn visit_arm(&mut self, node: &'ast Arm) {
            if self.violation.is_none() && !has_cfg_test(&node.attrs) {
                visit::visit_arm(self, node);
            }
        }

        fn visit_attribute(&mut self, node: &'ast Attribute) {
            if self.violation.is_none() && !is_doc_attr(node) {
                visit::visit_attribute(self, node);
            }
        }
    };
}

// ---------- SK-AR-02: Pure-core AST visitor ----------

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

// ---------- SK-AR-07: Product-neutrality AST visitor ----------

struct ProductNeutralityVisitor<'a> {
    rel: &'a Path,
    violation: Option<String>,
}

impl ProductNeutralityVisitor<'_> {
    fn check_text(&mut self, text: &str) {
        if self.violation.is_some() {
            return;
        }
        for word in split_identifier_words(text) {
            if FORBIDDEN_PRODUCT_WORDS.contains(&word.as_str()) {
                self.violation = Some(format!(
                    "SK-AR-07 violation in `{}`: forbidden product term `{word}`",
                    self.rel.display()
                ));
                return;
            }
        }
    }

    fn scan_token_stream(&mut self, tokens: TokenStream) {
        for tt in tokens {
            if self.violation.is_some() {
                return;
            }
            match tt {
                TokenTree::Group(group) => self.scan_token_stream(group.stream()),
                TokenTree::Ident(ident) => self.check_text(&ident.to_string()),
                TokenTree::Literal(lit) => {
                    if let Ok(parsed) = syn::parse2::<Lit>(TokenTree::Literal(lit).into()) {
                        match parsed {
                            Lit::Str(s) => self.check_text(&s.value()),
                            Lit::ByteStr(b) => {
                                self.check_text(&String::from_utf8_lossy(&b.value()));
                            }
                            Lit::CStr(c) => {
                                self.check_text(&c.value().to_string_lossy());
                            }
                            _ => {}
                        }
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for ProductNeutralityVisitor<'_> {
    skip_cfg_test_and_doc!();

    fn visit_meta_list(&mut self, node: &'ast MetaList) {
        self.visit_path(&node.path);
        self.scan_token_stream(node.tokens.clone());
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_path(&node.path);
        self.scan_token_stream(node.tokens.clone());
    }

    fn visit_ident(&mut self, node: &'ast Ident) {
        self.check_text(&node.to_string());
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.check_text(&node.value());
    }

    fn visit_lit_byte_str(&mut self, node: &'ast LitByteStr) {
        self.check_text(&String::from_utf8_lossy(&node.value()));
    }

    fn visit_lit_cstr(&mut self, node: &'ast LitCStr) {
        self.check_text(&node.value().to_string_lossy());
    }
}

/// Splits text into lowercase word segments respecting `_`, punctuation, digit, and CamelCase
/// boundaries so `Transport`/`ExportFailed`/`TestSupport` remain distinct from `sport`.
pub fn split_identifier_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for run in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if run.is_empty() {
            continue;
        }
        let chars: Vec<char> = run.chars().collect();
        let mut start = 0;
        for idx in 1..chars.len() {
            let (Some(&prev), Some(&curr)) = (chars.get(idx - 1), chars.get(idx)) else {
                continue;
            };
            let next = chars.get(idx + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_digit() && curr.is_ascii_alphabetic())
                || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()));
            if boundary {
                if let Some(slice) = chars.get(start..idx) {
                    words.push(slice.iter().collect::<String>().to_ascii_lowercase());
                }
                start = idx;
            }
        }
        if let Some(slice) = chars.get(start..) {
            words.push(slice.iter().collect::<String>().to_ascii_lowercase());
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn pure_core_path_matcher_covers_core_auth_http_pure_parsers_and_excludes_tests() {
        for included in [
            "crates/kernel/core/src/lib.rs",
            "crates/kernel/core/src/money.rs",
            "crates/mech/iam/src/proto/credential/signed_token.rs",
            "crates/mech/iam/src/proto/access/policy.rs",
            "crates/mech/iam/src/proto/credential/password.rs",
            "crates/mech/iam/src/port.rs",
            "crates/mech/iam/src/engine.rs",
            "crates/web/http/src/lib.rs",
            "crates/web/http/src/outbound.rs",
            "crates/web/http/src/webhook.rs",
            "crates/web/http/src/problem.rs",
            "crates/web/http/src/etag.rs",
            "crates/web/http/src/origin.rs",
            "crates/web/http/src/idempotency.rs",
            "crates/web/http/src/disposition.rs",
            "crates/web/http-client/src/url.rs",
            "crates/web/http-client/src/retry.rs",
            "crates/ai/llm/src/chat.rs",
            "crates/ai/llm/src/sse.rs",
            "crates/ai/llm/src/protocol/mod.rs",
            "crates/ai/llm/src/protocol/openai.rs",
            "crates/ai/llm/src/protocol/gemini.rs",
            "crates/storage/postgres/src/sqlstate.rs",
            "crates/storage/object-store/src/pure.rs",
            "crates/storage/object-store/src/pure/mod.rs",
            "crates/storage/object-store/src/pure/sigv4.rs",
            "crates/web/openapi/src/pure.rs",
            "crates/web/openapi/src/pure/audit.rs",
            "crates/web/openapi/src/model.rs",
            "crates/web/openapi/src/model/types.rs",
            "crates/storage/sqlite/src/pure.rs",
            "crates/storage/postgres/src/pure.rs",
            "crates/ai/mcp-gateway/src/pure.rs",
            "crates/ai/mcp-gateway/src/protocol.rs",
            "crates/ai/mcp-gateway/src/protocol/codec.rs",
            "crates/ext/notify/src/pure/mod.rs",
            "crates/ext/notify/src/pure/signing.rs",
            "crates/ext/workflow/src/pure/mod.rs",
            "crates/ext/workflow/src/pure/fsm.rs",
            "crates/ext/workflow/src/pure/approval.rs",
            "crates/ext/ledger/src/pure/mod.rs",
            "crates/ext/ledger/src/pure/model.rs",
            "crates/ext/ledger/src/pure/hold.rs",
            "crates/ext/payment/src/pure/mod.rs",
            "crates/ext/payment/src/pure/intent.rs",
            "crates/ext/payment/src/pure/reconcile.rs",
        ] {
            assert!(
                is_pure_core_source_path(Path::new(included)),
                "expected pure-core match for `{included}`"
            );
        }

        for excluded in [
            "crates/web/axum/src/lib.rs",
            "crates/web/axum/src/admission.rs",
            "crates/web/http-client/src/transport.rs",
            "crates/ai/llm/src/client.rs",
            "crates/storage/object-store/src/pure/tests.rs",
            "crates/web/http/src/tests.rs",
            "crates/base/core/src/tests.rs",
            "crates/base/core/src/tests/helpers.rs",
            "crates/base/core/tests/integration.rs",
            "crates/security/auth/src/jwt_test.rs",
            "crates/security/iam/tests/contracts.rs",
            "crates/web/testing/src/lib.rs",
            "crates/ext/workflow/src/sqlite.rs",
            "crates/ext/workflow/src/postgres.rs",
            "crates/ext/ledger/src/sqlite.rs",
            "crates/ext/ledger/src/postgres.rs",
            "crates/ext/payment/src/sqlite.rs",
            "crates/ext/payment/src/postgres.rs",
            "crates/ext/notify/src/providers/webhook.rs",
        ] {
            assert!(
                !is_pure_core_source_path(Path::new(excluded)),
                "expected non-pure or test exclusion for `{excluded}`"
            );
        }
    }

    #[test]
    fn workspace_metadata_collects_grouped_crates_and_catches_nested_violations() {
        // Grouped path matcher checks for core & DB boundaries.
        assert!(is_core_crate_source_path(Path::new(
            "crates/base/core/src/error.rs"
        )));
        for non_core in [
            "crates/base/core/tests/error.rs",
            "crates/security/auth/src/lib.rs",
            "src/lib.rs",
        ] {
            assert!(!is_core_crate_source_path(Path::new(non_core)));
        }
        assert!(is_db_adapter_source_path(Path::new(
            "crates/infra/sqlite/src/idempotency.rs"
        )));
        assert!(is_db_adapter_source_path(Path::new(
            "crates/infra/postgres/src/pool.rs"
        )));
        assert!(is_db_adapter_source_path(Path::new(
            "crates/mech/workflow/src/sqlite.rs"
        )));
        assert!(is_db_adapter_source_path(Path::new(
            "crates/mech/workflow/src/postgres.rs"
        )));
        assert!(is_db_adapter_source_path(Path::new(
            "crates/mech/ledger/src/sqlite.rs"
        )));
        assert!(is_db_adapter_source_path(Path::new(
            "crates/mech/payment/src/postgres.rs"
        )));
        assert!(!is_db_adapter_source_path(Path::new(
            "crates/mech/payment/src/pure/intent.rs"
        )));
        assert!(!is_db_adapter_source_path(Path::new(
            "crates/mech/workflow/src/pure/fsm.rs"
        )));
        assert!(!is_db_adapter_source_path(Path::new(
            "crates/infra/postgres/tests/postgres.rs"
        )));

        // Real workspace cargo metadata discovery and clean aggregate gates.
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

        let files = collect_library_rs_files(root, &meta).expect("collect workspace library rs");
        let rels: BTreeSet<PathBuf> = files
            .iter()
            .map(|p| strip_workspace_prefix(root, p))
            .collect();
        for expected in [
            "src/lib.rs",
            "crates/kernel/core/src/error.rs",
            "crates/kernel/http/src/problem.rs",
            "crates/infra/http-client/src/url.rs",
            "crates/infra/sqlite/src/idempotency.rs",
            "crates/infra/postgres/src/sqlstate.rs",
            "crates/mech/iam/src/proto/credential/password.rs",
            "crates/mech/llm/src/protocol/openai.rs",
            "crates/mech/llm/src/protocol/gemini.rs",
            "crates/infra/object-store/src/pure/list.rs",
            "crates/mech/mcp-gateway/src/gateway.rs",
            "crates/mech/notify/src/pure/signing.rs",
            "crates/mech/workflow/src/pure/fsm.rs",
            "crates/mech/workflow/src/sqlite.rs",
            "crates/mech/ledger/src/pure/model.rs",
            "crates/mech/ledger/src/sqlite.rs",
            "crates/mech/payment/src/pure/intent.rs",
            "crates/mech/payment/src/postgres.rs",
        ] {
            assert!(rels.contains(Path::new(expected)), "missing `{expected}`");
        }
        assert!(rels.iter().all(|rel| {
            !rel.starts_with("xtask")
                && !rel
                    .components()
                    .any(|c| matches!(c, Component::Normal(s) if s == "tests"))
        }));

        verify_pure_core_sources(root, &files).expect("pure-core passes");
        verify_core_protocol_purity(root, &files).expect("core protocol purity passes");
        verify_db_http_isolation(root, &files).expect("DB HTTP isolation passes");
        verify_prelude_budget(root).expect("prelude budget passes");
        verify_production_sloc_budget(root, &files).expect("production SLOC budget passes");
        verify_product_neutrality(root, &files).expect("product neutrality passes");

        // In-memory bad samples prove each aggregate gate catches violations in 2-level crates.
        let assert_catches = |matcher: fn(&Path) -> bool,
                              auditor: fn(&Path, &str) -> Result<(), String>,
                              target: &str,
                              bad_src: &str| {
            let err = audit_matching_sources("gate", root, &files, matcher, auditor, |p, rel| {
                if rel == Path::new(target) {
                    Ok(bad_src.to_owned())
                } else {
                    read_source_file(p, rel)
                }
            })
            .expect_err("must catch nested violation");
            assert!(err.contains(target), "error `{err}` should name `{target}`");
        };
        assert_catches(
            is_pure_core_source_path,
            audit_pure_core_source,
            "crates/kernel/http/src/problem.rs",
            "pub fn bad() { let _ = tokio::spawn(async {}); }",
        );
        assert_catches(
            is_pure_core_source_path,
            audit_pure_core_source,
            "crates/infra/postgres/src/sqlstate.rs",
            "pub fn bad() { let _ = std::env::var(\"X\"); }",
        );
        assert_catches(
            is_pure_core_source_path,
            audit_pure_core_source,
            "crates/mech/iam/src/proto/credential/password.rs",
            "use getrandom::getrandom;",
        );
        assert_catches(
            is_core_crate_source_path,
            audit_core_protocol_purity_source,
            "crates/kernel/core/src/error.rs",
            "pub struct ProblemDetails { pub status: u16 }",
        );
        assert_catches(
            is_db_adapter_source_path,
            audit_db_http_isolation_source,
            "crates/infra/sqlite/src/idempotency.rs",
            "use svrkit_http::IdempotencyMismatchPolicy;",
        );
        assert_catches(
            is_db_adapter_source_path,
            audit_db_http_isolation_source,
            "crates/mech/workflow/src/sqlite.rs",
            "use svrkit_http::ProblemDetails;",
        );
        assert_catches(
            is_pure_core_source_path,
            audit_pure_core_source,
            "crates/mech/workflow/src/pure/fsm.rs",
            "use tokio::sync::Mutex;",
        );
        assert_catches(
            is_pure_core_source_path,
            audit_pure_core_source,
            "crates/mech/ledger/src/pure/model.rs",
            "pub fn bad() { let _ = std::time::SystemTime::now(); }",
        );
        assert_catches(
            is_db_adapter_source_path,
            audit_db_http_isolation_source,
            "crates/mech/payment/src/postgres.rs",
            "use svrkit_http::ProblemDetails;",
        );
        assert_catches(
            |p| !is_test_source_path(p),
            audit_product_neutrality_source,
            "crates/mech/mcp-gateway/src/gateway.rs",
            "pub const LEAK: &str = \"urn:bytron:mcp\";",
        );

        // Fail closed on missing library sources or zero matched files.
        let missing: CargoMetadata = serde_json::from_str(
            r#"{"workspace_members":["m"],"packages":[{"id":"m","name":"svrkit-missing","manifest_path":"crates/ghost/Cargo.toml","targets":[{"name":"m","kind":["lib"],"src_path":"crates/ghost/src/lib.rs"}]}]}"#,
        )
        .expect("parse fixture");
        assert!(collect_library_rs_files(root, &missing).is_err());
        assert!(verify_core_protocol_purity(root, &[]).is_err());
    }

    #[test]
    fn product_neutrality_avoids_false_positives_and_catches_prod_leaks() {
        let clean = r#"
            //! Docs mentioning sport, bytron, and tproject are ignored.
            // Regular comments mentioning sport / bytron / tproject are ignored.
            /// Transport error docs referencing sport.
            pub enum ClientError {
                Transport(String),
                ExportFailed,
                TestSupport,
            }
            pub fn redact_transport_error() -> &'static str {
                "transport-export-support"
            }

            #[cfg(test)]
            mod tests {
                const URN: &str = "urn:sport:problem:bad";
                struct BytronFixture;
                const PROJ: &str = "tproject";
            }

            #[cfg(all(test, feature = "extra"))]
            fn test_only_helper() {
                let _ = "bytron";
            }
        "#;
        assert!(
            audit_product_neutrality_source(Path::new("crates/web/http-client/src/lib.rs"), clean)
                .is_ok()
        );

        for leak in [
            "pub struct SportConfig;",
            r#"const URN: &str = "urn:sport:problem:bad";"#,
            "pub fn bytron_handler() {}",
            r#"const PROJECT: &str = "tproject";"#,
            r#"pub fn msg() -> String { format!("urn:sport:err") }"#,
            r#"#[serde(rename = "bytron_id")] pub struct Payload;"#,
            r#"#[cfg(not(test))] const PROD_TAG: &str = "tproject";"#,
            r#"const BYTES: &[u8] = b"sport_v2";"#,
            r##"const RAW: &str = r#"urn:bytron:v1"#;"##,
            r#"const CSTR: &core::ffi::CStr = c"tproject";"#,
        ] {
            assert!(
                audit_product_neutrality_source(Path::new("crates/base/core/src/lib.rs"), leak)
                    .is_err(),
                "expected product leak detection for `{leak}`"
            );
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
        assert!(audit_pure_core_source(Path::new("crates/web/http/src/problem.rs"), clean).is_ok());

        // File-level `#![cfg(test)]` is skipped completely.
        let cfg_test_file = r#"
            #![cfg(test)]
            fn helper() { let _ = std::env::var("HOME"); }
        "#;
        assert!(
            audit_pure_core_source(Path::new("crates/base/core/src/helper.rs"), cfg_test_file)
                .is_ok()
        );

        // False-negative regressions: nested use groups, aliases, macros, attributes, cfg(not(test))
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
                audit_pure_core_source(Path::new("crates/web/http/src/problem.rs"), violation)
                    .is_err(),
                "expected pure-core AST violation for `{violation}`"
            );
        }
    }

    #[test]
    fn core_protocol_purity_allows_clean_core_and_rejects_protocol_leaks() {
        let clean = r#"
            //! Docs may explain that ProblemDetails, status_code, with_status_override,
            //! SQLSTATE, and IdempotencyMismatchPolicy now live in adapter crates.
            // Comments about status_code / ProblemDetails / IdempotencyMismatchPolicy are ignored.
            pub enum ErrorKind {
                BadRequest,
                Internal,
            }

            pub struct ApplicationError {
                kind: ErrorKind,
            }

            impl ApplicationError {
                pub fn kind(&self) -> ErrorKind {
                    self.kind
                }
            }

            fn internal_helper() -> &'static str {
                "status_code ProblemDetails SQLSTATE IdempotencyMismatchPolicy"
            }

            #[cfg(test)]
            mod tests {
                pub struct ProblemDetails;
                pub fn status_code() -> u16 { 500 }
                pub fn classify_sqlstate(_: &str) {}
            }
        "#;
        assert!(
            audit_core_protocol_purity_source(Path::new("crates/base/core/src/error.rs"), clean)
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
                audit_core_protocol_purity_source(Path::new("crates/base/core/src/error.rs"), leak)
                    .is_err(),
                "expected core protocol-purity violation for `{leak}`"
            );
        }
    }

    #[test]
    fn db_http_isolation_allows_pure_db_outcomes_and_rejects_http_mismatch_policy() {
        let clean = r#"
            //! Callers in the HTTP layer may map IdempotencyOutcome::Mismatch via
            //! svrkit_http::IdempotencyMismatchPolicy (Conflict409 / Rejected422).
            // Comment mentioning svrkit_http::IdempotencyMismatchPolicy is ignored.
            use svrkit_core::{IdempotencyKey, IdempotencyOutcome};

            pub enum StoreError {
                Conflict,
            }

            pub fn describe() -> &'static str {
                "map conflict via HTTP IdempotencyMismatchPolicy in handler"
            }

            #[cfg(test)]
            mod tests {
                use svrkit_http::IdempotencyMismatchPolicy;
                fn map_test(p: IdempotencyMismatchPolicy) { let _ = p; }
            }
        "#;
        assert!(
            audit_db_http_isolation_source(
                Path::new("crates/storage/sqlite/src/idempotency.rs"),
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
                    Path::new("crates/storage/postgres/src/idempotency.rs"),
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
            //! Doc comments and regular comments do not count.
            use std::fmt;
            pub(crate) use crate::InternalOnly;

            pub use crate::{
                A, B, C, D, E,
                F, G, H, I, J,
            };

            #[cfg(feature = "axum")]
            pub use crate::{K, L, M};

            #[cfg(feature = "server")]
            pub use crate::nested::{self, N as AliasN};

            #[cfg(test)]
            mod tests {
                pub use crate::{T1, T2, T3, T4, T5};
            }
        "#;
        assert_eq!(
            audit_prelude_budget_source(Path::new("src/prelude.rs"), exact_15)
                .expect("15 exported symbols should pass"),
            15
        );

        let over_16 = r#"
            pub use crate::{
                A, B, C, D, E, F, G, H,
                I, J, K, L, M, N, O, P,
            };
        "#;
        let err = audit_prelude_budget_source(Path::new("src/prelude.rs"), over_16)
            .expect_err("16 exported symbols must exceed budget");
        assert!(err.contains("16"));

        let glob = "pub use crate::core::*;";
        assert!(audit_prelude_budget_source(Path::new("src/prelude.rs"), glob).is_err());
    }

    #[test]
    fn production_sloc_audit_strips_comments_and_cfg_test_and_enforces_ratchet() {
        let sample = r#"
            //! Module doc comment
            /* Nested /* block */ comment */
            pub const URL: &str = "https://example.com//not-a-comment";
            pub struct S {
                pub x: u32,
                #[cfg(test)]
                pub hook: Option<u32>,
            }
            // Line comment
            pub fn f() -> u32 {
                1
            }

            #[cfg(test)]
            mod tests {
                use super::*;
                #[test]
                fn t() {
                    let s = "{ not unbalanced";
                    assert!(!s.is_empty());
                }
            }
        "#;
        // Counted lines: URL, struct S {, pub x: u32,, }, pub fn f() -> u32 {, 1, } => 7 lines.
        assert_eq!(
            audit_production_sloc_source(Path::new("crates/foo/src/lib.rs"), sample).unwrap(),
            7
        );

        let exact = (0..MAX_PRODUCTION_RS_SLOC)
            .map(|i| format!("pub const C_{i}: usize = {i};"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            audit_production_sloc_source(Path::new("crates/foo/src/exact.rs"), &exact).unwrap(),
            MAX_PRODUCTION_RS_SLOC
        );

        let over = format!("{exact}\npub const OVERFLOW: usize = 1;\n");
        let err = audit_production_sloc_source(Path::new("crates/foo/src/over.rs"), &over)
            .expect_err("exceeding MAX_PRODUCTION_RS_SLOC must fail");
        assert!(err.contains("1401"));
    }
}
