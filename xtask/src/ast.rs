//! AST & layout audits:
//! - `SK-AR-02` purity, core/DB protocol isolation, DDL allowlist, PG `<schema>.` hygiene
//! - `SK-AR-07` product neutrality
//! - Static redlines: forbid `tokio::task_local!`, `pub fn *_for_tests`, public `Result<_, String>` / `Result<_, &str>`, and cross-module `pub use crate::` duplicates
//! - Dual-class `*Config` / `*Policy` encapsulation:
//!   - `*Policy`: 100% private fields (Parse, don't validate)
//!   - `*Config`: 100% `pub` fields + `#[non_exhaustive]` + `impl Default` + no `pub fn with_*`
//! - `G2` thin `mod.rs` and `G7` single module layout (forbid `<topic>.rs` + `<topic>/`)
//! - Intra-crate module direction (`svrkit-web`, `svrkit-db`), single import path, and no duplicate `pub const`
//! - `<= 1,100` production SLOC and `<= 1,200` physical lines per non-test file

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, Path as SynPath, Type, UseTree};

use crate::arch::{
    CargoMetadata, SvrkitMetadata, collect_files_with_ext, finish, package_meta, workspace_packages,
};

const MAX_PROD_SLOC: usize = 1_100;
const MAX_PHYSICAL_LINES: usize = 1_200;
const ROOT_SINGLE_PATH_CRATES: &[(&str, &[&str])] = &[
    ("svrkit-openapi", &[]),
    ("svrkit-object-store", &[]),
    ("svrkit-http-client", &["oidc"]),
];
const PURE_CRATES: &[&str] = &["tokio", "hyper", "reqwest", "sqlx", "getrandom", "rand"];
const PURE_IDENTS: &[&str] = &["SystemTime", "Instant"];
const CORE_FORBIDDEN: &[&str] = &[
    "StatusCode",
    "HeaderMap",
    "HeaderName",
    "HeaderValue",
    "ProblemDetails",
    "ProblemPolicy",
    "IdempotencyMismatchPolicy",
    "classify_http_status",
    "WebOrigin",
    "EntityTag",
    "axum",
    "sqlstate",
    "SQLSTATE",
];
const DB_FORBIDDEN: &[&str] = &[
    "svrkit_web",
    "axum",
    "ProblemDetails",
    "ProblemPolicy",
    "IdempotencyMismatchPolicy",
    "StatusCode",
];
const INFRA_TABLES: &[&str] = &[
    "_schema_migrations",
    "idempotency_receipts",
    "audit_log_entries",
    "outbox_jobs",
];
const L1_DOMAIN_ERRORS: &[(&str, &str)] = &[
    ("svrkit-db", "PgError"),
    ("svrkit-db", "SqliteError"),
    ("svrkit-http-client", "TransportError"),
    ("svrkit-http-client", "OidcHttpError"),
    ("svrkit-object-store", "StorageError"),
    ("svrkit-authn", "PasswordServiceError"),
];
const NEUTRALITY_TERMS: &[&str] = &[
    "tproject",
    "bytron",
    "spt1",
    "sps1_",
    "badminton",
    "problemlegacymirror",
    "requestiduuidorv7",
];

pub fn audit_workspace_sources(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    let mut errors = Vec::new();
    for pkg in workspace_packages(metadata) {
        let (Some(meta), Some(crate_dir)) = (package_meta(pkg), pkg.manifest_path.parent()) else {
            continue;
        };
        if meta.role.as_deref() == Some("tooling") {
            continue;
        }
        let src_dir = crate_dir.join("src");
        check_g7_dual_layout(root, &src_dir, &mut errors)?;

        let mut rs_files = Vec::new();
        collect_files_with_ext(&src_dir, "rs", &mut rs_files)?;
        let is_core = pkg.name == "svrkit-core";
        let is_infra_db = pkg.name == "svrkit-db";

        // Parse crate files once to support crate-wide Default/ValidateConfig/SafeDiagnosticError impl, duplicate pub const & single-import-path checks.
        let mut parsed_files: Vec<(PathBuf, PathBuf, usize, syn::File)> = Vec::new();
        let mut default_impl_structs: BTreeSet<String> = BTreeSet::new();
        let mut validate_config_impls: BTreeSet<String> = BTreeSet::new();
        let mut safe_diagnostic_impls: BTreeSet<String> = BTreeSet::new();
        let mut from_app_error_impls: BTreeSet<String> = BTreeSet::new();
        let mut pub_field_configs: Vec<(String, PathBuf, usize, bool)> = Vec::new();
        let mut pub_enum_configs: Vec<(String, PathBuf, usize)> = Vec::new();
        let mut pub_consts: BTreeMap<(String, String, String), (PathBuf, usize)> = BTreeMap::new();

        for file in rs_files {
            if file
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name == "tests.rs" || name.ends_with("_tests.rs"))
            {
                continue;
            }
            let rel_src = file.strip_prefix(&src_dir).unwrap_or(&file).to_path_buf();
            let rel_root = file.strip_prefix(root).unwrap_or(&file).to_path_buf();
            let content = fs::read_to_string(&file)
                .map_err(|e| format!("read {}: {e}", rel_root.display()))?;
            let physical_lines = content.lines().count();
            let parsed = syn::parse_file(&content)
                .map_err(|e| format!("parse {}: {e}", rel_root.display()))?;
            collect_trait_impls(
                &parsed,
                &mut default_impl_structs,
                &mut validate_config_impls,
                &mut safe_diagnostic_impls,
                &mut from_app_error_impls,
            );
            parsed_files.push((rel_src, rel_root, physical_lines, parsed));
        }

        for (rel_src, rel_root, physical_lines, parsed) in &parsed_files {
            for attr in &parsed.attrs {
                check_doc_attr(attr, rel_root, &mut errors);
            }

            if rel_src.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
                check_g2_thin_mod(rel_root, parsed, &mut errors);
                check_mod_no_dual_leaf_export(rel_root, parsed, &mut errors);
            }
            if rel_src == Path::new("lib.rs") {
                check_single_import_path(pkg.name.as_str(), rel_root, parsed, &mut errors);
            }
            check_test_module_declarations(rel_root, parsed, &mut errors);

            let top_mod = top_module_name(rel_src);
            let mod_depth = module_depth(rel_src);
            let is_pg_hygiene = pkg.name == "svrkit-db" && top_mod == "pg";
            let const_bucket = if pkg.name == "svrkit-db" && matches!(top_mod, "pg" | "sqlite") {
                top_mod.to_owned()
            } else {
                String::new()
            };
            check_duplicate_pub_consts(
                rel_root,
                parsed,
                &const_bucket,
                &mut pub_consts,
                &mut errors,
            );

            let mut sloc = BTreeSet::new();
            let mut visitor = FileAuditor {
                pkg_name: pkg.name.as_str(),
                top_mod,
                mod_depth,
                rel_path: rel_root,
                is_pure: is_module_pure(meta, rel_src),
                is_core,
                is_infra_db,
                is_pg_hygiene,
                pub_field_configs: &mut pub_field_configs,
                pub_enum_configs: &mut pub_enum_configs,
                errors: &mut errors,
            };
            for item in &parsed.items {
                if has_cfg_test_attr(item) {
                    continue;
                }
                collect_sloc_lines(item, &mut sloc);
                visitor.visit_item(item);
            }
            if sloc.len() > MAX_PROD_SLOC {
                errors.push(format!(
                    "SLOC: {} has {} lines (max {MAX_PROD_SLOC})",
                    rel_root.display(),
                    sloc.len()
                ));
            }
            if *physical_lines > MAX_PHYSICAL_LINES {
                errors.push(format!(
                    "File-Lines: {} has {physical_lines} physical lines (max {MAX_PHYSICAL_LINES}; split inline tests into `<name>_tests.rs`)",
                    rel_root.display(),
                ));
            }
        }

        for (name, rel_root, line, has_non_exhaustive) in pub_field_configs {
            if !has_non_exhaustive {
                errors.push(format!(
                    "Config-DualClass: {}:{} `{name}` must have `#[non_exhaustive]`",
                    rel_root.display(),
                    line
                ));
            }
            if !default_impl_structs.contains(&name) {
                errors.push(format!(
                    "Config-DualClass: {}:{} `{name}` must implement `Default`",
                    rel_root.display(),
                    line
                ));
            }
            if !validate_config_impls.contains(&name) {
                errors.push(format!(
                    "Config-Validate: {}:{} `{name}` must implement `ValidateConfig`",
                    rel_root.display(),
                    line
                ));
            }
        }
        for (name, rel_root, line) in pub_enum_configs {
            if !validate_config_impls.contains(&name) {
                errors.push(format!(
                    "Config-Validate: {}:{} `{name}` must implement `ValidateConfig`",
                    rel_root.display(),
                    line
                ));
            }
        }
        for &(err_pkg, err_name) in L1_DOMAIN_ERRORS {
            if pkg.name == err_pkg {
                if !safe_diagnostic_impls.contains(err_name) {
                    errors.push(format!(
                        "L1-Domain-Error: `{err_pkg}::{err_name}` must implement `SafeDiagnosticError`"
                    ));
                }
                if !from_app_error_impls.contains(err_name) {
                    errors.push(format!(
                        "L1-Domain-Error: `{err_pkg}::{err_name}` must implement `From<{err_name}> for ApplicationError`"
                    ));
                }
            }
        }
    }
    finish(errors)
}

fn top_module_name(rel_src: &Path) -> &str {
    rel_src
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .map(|s| s.strip_suffix(".rs").unwrap_or(s))
        .unwrap_or("")
}

fn module_depth(rel_src: &Path) -> usize {
    let s = rel_src.to_string_lossy().replace('\\', "/");
    let stem = s.strip_suffix(".rs").unwrap_or(&s);
    if matches!(stem, "lib" | "main") {
        return 0;
    }
    let stem = stem.strip_suffix("/mod").unwrap_or(stem);
    stem.split('/').filter(|part| !part.is_empty()).count()
}

fn check_g7_dual_layout(root: &Path, dir: &Path, errors: &mut Vec<String>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut dirs = BTreeSet::new();
    let mut rs_stems = BTreeSet::new();
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("dir entry: {e}"))?.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                dirs.insert(name.to_owned());
            }
            subdirs.push(path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|n| n.to_str())
        {
            rs_stems.insert(stem.to_owned());
        }
    }
    for dup in dirs.intersection(&rs_stems) {
        let rel = dir.strip_prefix(root).unwrap_or(dir);
        errors.push(format!(
            "G7-Dual-Layout: {}/{dup}.rs coexists with {}/{dup}/",
            rel.display(),
            rel.display()
        ));
    }
    for sub in subdirs {
        check_g7_dual_layout(root, &sub, errors)?;
    }
    Ok(())
}

fn check_g2_thin_mod(rel_root: &Path, parsed: &syn::File, errors: &mut Vec<String>) {
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        let ok = match item {
            Item::Use(_) => true,
            Item::Mod(m) => m.content.is_none(),
            _ => false,
        };
        if !ok {
            let line = item_first_line(item);
            errors.push(format!(
                "G2-Thin-Mod: {}:{} mod.rs may only contain `mod` declarations and `use`/`pub use` re-exports",
                rel_root.display(),
                line
            ));
            break;
        }
    }
}

fn check_duplicate_pub_consts(
    rel_root: &Path,
    parsed: &syn::File,
    bucket: &str,
    seen: &mut BTreeMap<(String, String, String), (PathBuf, usize)>,
    errors: &mut Vec<String>,
) {
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        let Item::Const(c) = item else { continue };
        if !matches!(c.vis, syn::Visibility::Public(_)) {
            continue;
        }
        let name = c.ident.to_string();
        let cfg_key = cfg_signature(&c.attrs);
        let line = c.ident.span().start().line;
        let key = (bucket.to_owned(), cfg_key, name.clone());
        if let Some((prev_path, prev_line)) = seen.insert(key, (rel_root.to_path_buf(), line)) {
            errors.push(format!(
                "Duplicate-Pub-Const: {}:{} duplicates `pub const {name}` (previously defined at {}:{prev_line})",
                rel_root.display(),
                line,
                prev_path.display()
            ));
        }
    }
}

fn check_single_import_path(
    pkg_name: &str,
    rel_root: &Path,
    parsed: &syn::File,
    errors: &mut Vec<String>,
) {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    let allowed_pub_mods = ROOT_SINGLE_PATH_CRATES
        .iter()
        .find(|&&(name, _)| name == pkg_name)
        .map(|&(_, allowed)| allowed);

    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        if let Some(allowed) = allowed_pub_mods
            && let Item::Mod(m) = item
            && matches!(m.vis, syn::Visibility::Public(_))
        {
            let mod_name = m.ident.to_string();
            if !allowed.contains(&mod_name.as_str()) {
                errors.push(format!(
                    "Single-Import-Path: {}:{} `{pkg_name}` must keep `{mod_name}` private (root single-path export contract)",
                    rel_root.display(),
                    m.ident.span().start().line
                ));
            }
        }
        let Item::Use(u) = item else { continue };
        if !matches!(u.vis, syn::Visibility::Public(_)) {
            continue;
        }
        let cfg_key = cfg_signature(&u.attrs);
        let line = u.use_token.span.start().line;
        let mut names = Vec::new();
        collect_exported_use_names(&u.tree, &mut names);
        for name in names {
            if name == "_" || name == "*" {
                continue;
            }
            if let Some(prev) = seen.insert((cfg_key.clone(), name.clone()), line) {
                errors.push(format!(
                    "Single-Import-Path: {}:{} duplicate `pub use` export `{name}` (previously at line {prev})",
                    rel_root.display(),
                    line
                ));
            }
        }
    }
}

fn check_mod_no_dual_leaf_export(rel_root: &Path, parsed: &syn::File, errors: &mut Vec<String>) {
    let mut pub_mods: BTreeMap<String, usize> = BTreeMap::new();
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        if let Item::Mod(m) = item
            && matches!(m.vis, syn::Visibility::Public(_))
        {
            pub_mods.insert(m.ident.to_string(), m.ident.span().start().line);
        }
    }
    if pub_mods.is_empty() {
        return;
    }
    let mut reported: BTreeSet<String> = BTreeSet::new();
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        let Item::Use(u) = item else { continue };
        if !matches!(u.vis, syn::Visibility::Public(_)) {
            continue;
        }
        let mut paths = Vec::new();
        flatten_use_tree(&u.tree, Vec::new(), &mut paths);
        let line = u.use_token.span.start().line;
        for segs in paths {
            let candidate = match segs.as_slice() {
                [first, ..] if first == "self" => segs.get(1).map(String::as_str),
                [first, ..] => Some(first.as_str()),
                [] => None,
            };
            if let Some(leaf) = candidate
                && let Some(&mod_line) = pub_mods.get(leaf)
                && reported.insert(leaf.to_owned())
            {
                errors.push(format!(
                    "Single-Import-Path: {}:{} re-exports from `pub mod {leaf}` (declared at line {mod_line}); make `{leaf}` private (`mod {leaf};`) to eliminate redundant multi-path exports",
                    rel_root.display(),
                    line
                ));
            }
        }
    }
}

fn check_test_module_declarations(rel_root: &Path, parsed: &syn::File, errors: &mut Vec<String>) {
    check_test_mods_in_items(rel_root, &parsed.items, false, errors);
}

fn check_test_mods_in_items(
    rel_root: &Path,
    items: &[Item],
    inside_cfg_test: bool,
    errors: &mut Vec<String>,
) {
    for item in items {
        let item_is_cfg_test = inside_cfg_test || has_cfg_test_attr(item);
        if let Item::Mod(m) = item {
            let name = m.ident.to_string();
            let path_attr = extract_path_attr(&m.attrs);
            let path_is_test_file = path_attr.as_deref().is_some_and(|raw| {
                Path::new(raw)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|fname| fname == "tests.rs" || fname.ends_with("_tests.rs"))
            });
            let is_test_file_mod = m.content.is_none()
                && (name == "tests" || name.ends_with("_tests") || path_is_test_file);
            if is_test_file_mod && !item_is_cfg_test {
                errors.push(format!(
                    "Test-Module-Gate: {}:{} `mod {name};` mounts a test file without `#[cfg(test)]`",
                    rel_root.display(),
                    m.ident.span().start().line
                ));
            }
            if let Some((_, sub_items)) = &m.content {
                check_test_mods_in_items(rel_root, sub_items, item_is_cfg_test, errors);
            }
        }
    }
}

fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        if !attr.path().is_ident("path") {
            return None;
        }
        if let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(ExprLit {
                lit: Lit::Str(lit), ..
            }) = &nv.value
        {
            return Some(lit.value());
        }
        None
    })
}

fn cfg_signature(attrs: &[Attribute]) -> String {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .map(|a| {
            a.meta
                .to_token_stream()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn collect_exported_use_names(tree: &UseTree, out: &mut Vec<String>) {
    match tree {
        UseTree::Path(p) => collect_exported_use_names(&p.tree, out),
        UseTree::Name(n) => out.push(n.ident.to_string()),
        UseTree::Rename(r) => out.push(r.rename.to_string()),
        UseTree::Glob(_) => out.push("*".to_owned()),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_exported_use_names(item, out);
            }
        }
    }
}

fn collect_trait_impls(
    parsed: &syn::File,
    default_out: &mut BTreeSet<String>,
    validate_out: &mut BTreeSet<String>,
    safe_diag_out: &mut BTreeSet<String>,
    from_app_err_out: &mut BTreeSet<String>,
) {
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        match item {
            Item::Struct(s) => {
                if has_derive_default(&s.attrs) {
                    default_out.insert(s.ident.to_string());
                }
            }
            Item::Impl(imp) => {
                if let Some((_, trait_path, _)) = &imp.trait_
                    && let Some(trait_seg) = trait_path.segments.last()
                    && let Type::Path(tp) = imp.self_ty.as_ref()
                    && let Some(seg) = tp.path.segments.last()
                {
                    let trait_name = trait_seg.ident.to_string();
                    let self_name = seg.ident.to_string();
                    match trait_name.as_str() {
                        "Default" => {
                            default_out.insert(self_name);
                        }
                        "ValidateConfig" => {
                            validate_out.insert(self_name);
                        }
                        "SafeDiagnosticError" => {
                            safe_diag_out.insert(self_name);
                        }
                        "From" if self_name == "ApplicationError" => {
                            if let syn::PathArguments::AngleBracketed(ab) = &trait_seg.arguments
                                && let Some(syn::GenericArgument::Type(Type::Path(src_tp))) =
                                    ab.args.first()
                                && let Some(src_seg) = src_tp.path.segments.last()
                            {
                                from_app_err_out.insert(src_seg.ident.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn has_derive_default(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let tokens = attr.meta.to_token_stream().to_string();
        tokens
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| tok == "Default")
    })
}

fn has_non_exhaustive(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("non_exhaustive"))
}

fn item_first_line(item: &Item) -> usize {
    item.to_token_stream()
        .into_iter()
        .next()
        .map_or(1, |tt| tt.span().start().line)
}

fn is_module_pure(meta: &SvrkitMetadata, rel_src: &Path) -> bool {
    if meta.pure == Some(true) {
        return true;
    }
    let s = rel_src.to_string_lossy().replace('\\', "/");
    let stem = s.strip_suffix(".rs").unwrap_or(&s);
    let stem = stem.strip_suffix("/mod").unwrap_or(stem);
    let matches_rule = |r: &String| stem == r || stem.starts_with(&format!("{r}/"));
    if meta.pure_default == Some(true) {
        !meta.io_modules.iter().any(matches_rule)
    } else {
        meta.pure_modules.iter().any(matches_rule)
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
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

fn has_cfg_test_attr(item: &Item) -> bool {
    item_attrs(item).iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let c: String = attr
            .meta
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        c.contains("(test)") || c.contains("(test,") || c.contains(",test)") || c.contains(",test,")
    })
}

fn collect_sloc_lines(item: &Item, lines: &mut BTreeSet<usize>) {
    struct DocStripper;
    impl syn::visit_mut::VisitMut for DocStripper {
        fn visit_attributes_mut(&mut self, attrs: &mut Vec<Attribute>) {
            attrs.retain(|a| !a.path().is_ident("doc"));
        }
    }
    let mut cloned = item.clone();
    syn::visit_mut::visit_item_mut(&mut DocStripper, &mut cloned);
    collect_stream_lines(cloned.into_token_stream(), lines);
}

fn collect_stream_lines(stream: TokenStream, lines: &mut BTreeSet<usize>) {
    for tt in stream {
        match tt {
            TokenTree::Group(g) => {
                lines.insert(g.span_open().start().line);
                lines.insert(g.span_close().start().line);
                collect_stream_lines(g.stream(), lines);
            }
            other => {
                lines.insert(other.span().start().line);
            }
        }
    }
}

struct FileAuditor<'a> {
    pkg_name: &'a str,
    top_mod: &'a str,
    mod_depth: usize,
    rel_path: &'a Path,
    is_pure: bool,
    is_core: bool,
    is_infra_db: bool,
    is_pg_hygiene: bool,
    pub_field_configs: &'a mut Vec<(String, PathBuf, usize, bool)>,
    pub_enum_configs: &'a mut Vec<(String, PathBuf, usize)>,
    errors: &'a mut Vec<String>,
}

impl<'ast> Visit<'ast> for FileAuditor<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !has_cfg_test_attr(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if item.content.is_some() {
            self.mod_depth += 1;
            visit::visit_item_mod(self, item);
            self.mod_depth -= 1;
        } else {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("doc") {
            check_doc_attr(attr, self.rel_path, self.errors);
            return;
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident.to_string();
        let line = ident.span().start().line;
        check_neutrality(&name, self.rel_path, line, "ident", self.errors);
        if self.is_pure && PURE_IDENTS.contains(&name.as_str()) {
            self.push_err("SK-AR-02", line, format!("pure file uses `{name}`"));
        }
        if self.is_core && CORE_FORBIDDEN.contains(&name.as_str()) {
            self.push_err("Core-Isolation", line, format!("uses `{name}`"));
        }
        if self.is_infra_db && DB_FORBIDDEN.contains(&name.as_str()) {
            self.push_err("DB-Isolation", line, format!("uses `{name}`"));
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        let name = item.ident.to_string();
        let line = item.ident.span().start().line;
        if self.pkg_name == "svrkit-db"
            && self.top_mod == "shared"
            && matches!(item.vis, syn::Visibility::Public(_))
            && matches!(name.as_str(), "Db" | "DbTx" | "DbQuery" | "DbRow")
        {
            self.push_err(
                "DB-No-Erasure",
                line,
                format!("`shared` must not define backend-erasing `{name}`"),
            );
        }
        if matches!(item.vis, syn::Visibility::Public(_))
            && let syn::Fields::Named(fields) = &item.fields
        {
            let pub_fields: Vec<&syn::Ident> = fields
                .named
                .iter()
                .filter(|f| matches!(f.vis, syn::Visibility::Public(_)))
                .filter_map(|f| f.ident.as_ref())
                .collect();
            if name.ends_with("Policy") {
                for id in pub_fields {
                    self.push_err(
                        "Private-Fields",
                        id.span().start().line,
                        format!("`{name}.{id}` is pub"),
                    );
                }
            } else if name.ends_with("Config") {
                let priv_fields: Vec<&syn::Ident> = fields
                    .named
                    .iter()
                    .filter(|f| !matches!(f.vis, syn::Visibility::Public(_)))
                    .filter_map(|f| f.ident.as_ref())
                    .collect();
                for id in priv_fields {
                    self.push_err(
                        "Config-DualClass",
                        id.span().start().line,
                        format!(
                            "`{name}.{id}` is private (use `pub` fields on `*Config` or rename invariant value objects to `*Policy`)"
                        ),
                    );
                }
                self.pub_field_configs.push((
                    name,
                    self.rel_path.to_path_buf(),
                    line,
                    has_non_exhaustive(&item.attrs),
                ));
            }
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if matches!(item.vis, syn::Visibility::Public(_)) {
            self.audit_public_sig(&item.sig, None);
        }
        visit::visit_item_fn(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if matches!(item.vis, syn::Visibility::Public(_)) {
            self.audit_public_type_for_result_string(
                &item.ty,
                item.ident.span().start().line,
                &format!("type `{}`", item.ident),
            );
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if matches!(item.vis, syn::Visibility::Public(_)) {
            let trait_name = item.ident.to_string();
            for trait_item in &item.items {
                if let syn::TraitItem::Fn(func) = trait_item {
                    self.audit_public_sig(&func.sig, Some(&trait_name));
                }
            }
        }
        visit::visit_item_trait(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if item.trait_.is_none()
            && let Type::Path(tp) = item.self_ty.as_ref()
            && let Some(seg) = tp.path.segments.last()
        {
            let type_name = seg.ident.to_string();
            for impl_item in &item.items {
                if let syn::ImplItem::Fn(func) = impl_item
                    && matches!(func.vis, syn::Visibility::Public(_))
                {
                    self.audit_public_sig(&func.sig, Some(&type_name));
                    let fn_name = func.sig.ident.to_string();
                    if type_name.ends_with("Config") && fn_name.starts_with("with_") {
                        self.push_err(
                            "Config-DualClass",
                            func.sig.ident.span().start().line,
                            format!(
                                "`{type_name}::{fn_name}` mechanical builder forbidden on pub-field `*Config` (mutate fields directly)"
                            ),
                        );
                    }
                }
            }
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        let name = item.ident.to_string();
        let line = item.ident.span().start().line;
        if self.pkg_name == "svrkit-db"
            && self.top_mod == "shared"
            && matches!(item.vis, syn::Visibility::Public(_))
            && name.starts_with("Db")
        {
            self.push_err(
                "DB-No-Erasure",
                line,
                format!("`shared` must not define backend-erasing enum `{name}`"),
            );
        }
        if matches!(item.vis, syn::Visibility::Public(_)) && name.ends_with("Config") {
            self.pub_enum_configs
                .push((name, self.rel_path.to_path_buf(), line));
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let line = path
            .segments
            .first()
            .map_or(1, |s| s.ident.span().start().line);
        self.check_path(&segs, line);
        visit::visit_path(self, path);
    }

    fn visit_item_use(&mut self, item_use: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        flatten_use_tree(&item_use.tree, Vec::new(), &mut paths);
        let line = item_use.use_token.span.start().line;
        let is_pub = matches!(item_use.vis, syn::Visibility::Public(_));
        let is_root_lib = self.rel_path.file_name().and_then(|n| n.to_str()) == Some("lib.rs");
        for segs in paths {
            let first = segs.first().map(String::as_str).unwrap_or("");
            if is_pub && !is_root_lib && first == "crate" {
                self.push_err(
                    "Single-Import-Path",
                    line,
                    format!(
                        "cross-module `pub use {}` creates duplicate public import path",
                        segs.join("::")
                    ),
                );
            }
            if is_pub && first.starts_with("svrkit_") {
                self.push_err(
                    "Single-Import-Path",
                    line,
                    format!(
                        "cross-crate `pub use {}` duplicates canonical import path from `{first}`",
                        segs.join("::")
                    ),
                );
            }
            self.check_path(&segs, line);
        }
        visit::visit_item_use(self, item_use);
    }

    fn visit_expr_lit(&mut self, expr_lit: &'ast ExprLit) {
        if let Lit::Str(lit) = &expr_lit.lit {
            self.audit_str_lit(&lit.value(), lit.span().start().line);
        }
        visit::visit_expr_lit(self, expr_lit);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "task_local")
        {
            let line = mac
                .path
                .segments
                .first()
                .map_or(1, |s| s.ident.span().start().line);
            self.push_err(
                "No-TaskLocal",
                line,
                "`task_local!` is forbidden across svrkit",
            );
        }
        self.scan_macro_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

impl FileAuditor<'_> {
    fn push_err(&mut self, tag: &str, line: usize, detail: impl std::fmt::Display) {
        let p = self.rel_path.display();
        self.errors.push(format!("{tag}: {p}:{line} {detail}"));
    }

    fn audit_public_sig(&mut self, sig: &syn::Signature, owner: Option<&str>) {
        let fn_name = sig.ident.to_string();
        let line = sig.ident.span().start().line;
        let label = match owner {
            Some(ty) => format!("`{ty}::{fn_name}`"),
            None => format!("`{fn_name}`"),
        };
        if fn_name.ends_with("_for_tests") {
            self.push_err(
                "No-Test-Backdoor",
                line,
                format!("public test backdoor {label} is forbidden"),
            );
        }
        if let syn::ReturnType::Type(_, ret_ty) = &sig.output {
            self.audit_public_type_for_result_string(ret_ty, line, &label);
        }
        for input in &sig.inputs {
            if let syn::FnArg::Typed(pat_ty) = input {
                self.audit_public_type_for_result_string(&pat_ty.ty, line, &label);
            }
        }
        for param in &sig.generics.params {
            if let syn::GenericParam::Type(tp) = param {
                for bound in &tp.bounds {
                    self.audit_type_param_bound_for_result_string(bound, line, &label);
                }
            }
        }
        if let Some(where_clause) = &sig.generics.where_clause {
            for pred in &where_clause.predicates {
                if let syn::WherePredicate::Type(pt) = pred {
                    for bound in &pt.bounds {
                        self.audit_type_param_bound_for_result_string(bound, line, &label);
                    }
                }
            }
        }
    }

    fn audit_type_param_bound_for_result_string(
        &mut self,
        bound: &syn::TypeParamBound,
        line: usize,
        label: &str,
    ) {
        if let syn::TypeParamBound::Trait(tb) = bound {
            self.audit_path_for_result_string(&tb.path, line, label);
        }
    }

    fn audit_public_type_for_result_string(&mut self, ty: &Type, line: usize, label: &str) {
        match ty {
            Type::Path(tp) => self.audit_path_for_result_string(&tp.path, line, label),
            Type::Reference(tr) => self.audit_public_type_for_result_string(&tr.elem, line, label),
            Type::Tuple(tt) => {
                for elem in &tt.elems {
                    self.audit_public_type_for_result_string(elem, line, label);
                }
            }
            Type::Slice(ts) => self.audit_public_type_for_result_string(&ts.elem, line, label),
            Type::Array(ta) => self.audit_public_type_for_result_string(&ta.elem, line, label),
            Type::Group(tg) => self.audit_public_type_for_result_string(&tg.elem, line, label),
            Type::Paren(tp) => self.audit_public_type_for_result_string(&tp.elem, line, label),
            Type::ImplTrait(it) => {
                for bound in &it.bounds {
                    self.audit_type_param_bound_for_result_string(bound, line, label);
                }
            }
            Type::TraitObject(to) => {
                for bound in &to.bounds {
                    self.audit_type_param_bound_for_result_string(bound, line, label);
                }
            }
            Type::BareFn(bf) => {
                if let syn::ReturnType::Type(_, ret_ty) = &bf.output {
                    self.audit_public_type_for_result_string(ret_ty, line, label);
                }
            }
            _ => {}
        }
    }

    fn audit_path_for_result_string(&mut self, path: &SynPath, line: usize, label: &str) {
        for seg in &path.segments {
            match &seg.arguments {
                syn::PathArguments::AngleBracketed(ab) => {
                    if seg.ident == "Result" {
                        let type_args: Vec<&Type> = ab
                            .args
                            .iter()
                            .filter_map(|arg| match arg {
                                syn::GenericArgument::Type(t) => Some(t),
                                _ => None,
                            })
                            .collect();
                        if let Some(err_ty) = type_args.get(1)
                            && is_bare_string_error_type(err_ty)
                        {
                            self.push_err(
                                "No-Result-String",
                                line,
                                format!("public API {label} exposes bare string error `Result<_, String/&str>`"),
                            );
                        }
                    }
                    for arg in &ab.args {
                        match arg {
                            syn::GenericArgument::Type(t) => {
                                self.audit_public_type_for_result_string(t, line, label);
                            }
                            syn::GenericArgument::AssocType(at) => {
                                self.audit_public_type_for_result_string(&at.ty, line, label);
                            }
                            _ => {}
                        }
                    }
                }
                syn::PathArguments::Parenthesized(pa) => {
                    if let syn::ReturnType::Type(_, ret_ty) = &pa.output {
                        self.audit_public_type_for_result_string(ret_ty, line, label);
                    }
                }
                syn::PathArguments::None => {}
            }
        }
    }

    fn audit_str_lit(&mut self, val: &str, line: usize) {
        check_neutrality(val, self.rel_path, line, "literal", self.errors);
        if self.is_infra_db || self.is_pg_hygiene {
            let (infra, pg) = (self.is_infra_db, self.is_pg_hygiene);
            check_sql_hygiene(val, self.rel_path, line, infra, pg, self.errors);
        }
    }

    fn scan_macro_tokens(&mut self, stream: TokenStream) {
        for tt in stream {
            match tt {
                TokenTree::Group(g) => self.scan_macro_tokens(g.stream()),
                TokenTree::Literal(lit) => {
                    if let Ok(Lit::Str(str_lit)) =
                        syn::parse2::<Lit>(TokenTree::Literal(lit).into())
                    {
                        self.audit_str_lit(&str_lit.value(), str_lit.span().start().line);
                    }
                }
                _ => {}
            }
        }
    }

    fn check_path(&mut self, segs: &[String], line: usize) {
        let first = segs.first().map(String::as_str).unwrap_or("");
        let second = segs.get(1).map(String::as_str).unwrap_or("");
        if first == "tokio" && second == "task_local" {
            self.push_err(
                "No-TaskLocal",
                line,
                "`tokio::task_local!` is forbidden across svrkit",
            );
        }
        if self.is_pure {
            if PURE_CRATES.contains(&first) {
                self.push_err("SK-AR-02", line, format!("pure file uses `{first}`"));
            }
            if first == "std" && matches!(second, "fs" | "net" | "env") {
                self.push_err("SK-AR-02", line, format!("pure file uses `std::{second}`"));
            }
            if self.is_core && first == "ring" && second == "rand" {
                self.push_err("SK-AR-02", line, "core file uses `ring::rand`");
            }
        }
        if self.is_core && CORE_FORBIDDEN.contains(&first) {
            let joined = segs.join("::");
            self.push_err("Core-Isolation", line, format!("uses `{joined}`"));
        }
        if self.is_infra_db && DB_FORBIDDEN.contains(&first) {
            self.push_err("DB-Isolation", line, format!("uses `{}`", segs.join("::")));
        }
        self.check_intra_crate_direction(first, second, segs, line);
    }

    fn check_intra_crate_direction(
        &mut self,
        first: &str,
        second: &str,
        segs: &[String],
        line: usize,
    ) {
        if self.pkg_name == "svrkit-web" {
            let is_from_fn = segs
                .last()
                .is_some_and(|s| matches!(s.as_str(), "from_fn" | "from_fn_with_state"))
                && (segs.len() == 1
                    || segs
                        .iter()
                        .any(|s| matches!(s.as_str(), "middleware" | "axum")));
            if is_from_fn {
                self.push_err(
                    "No-Middleware-FromFn",
                    line,
                    format!(
                        "svrkit-web production code must not use `{}` (use zero-Box::pin Tower Layer/Service)",
                        segs.join("::")
                    ),
                );
            }

            let target_top = resolve_internal_top_mod(segs, "svrkit_web", self.mod_depth);
            match self.top_mod {
                "protocol" => {
                    if let Some(target) = target_top
                        && matches!(
                            target,
                            "layer" | "extract" | "response" | "server" | "routing"
                        )
                    {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("web::protocol must not reference `{}`", segs.join("::")),
                        );
                    }
                    if matches!(first, "axum" | "tower" | "hyper" | "tokio") {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("web::protocol must not use `{first}`"),
                        );
                    }
                }
                "layer" => {
                    if let Some(target) = target_top
                        && matches!(target, "extract" | "response" | "server" | "routing")
                    {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("web::layer must not reference `{}`", segs.join("::")),
                        );
                    }
                    if first == "axum" {
                        self.push_err("Module-Direction", line, "web::layer must not use `axum`");
                    }
                }
                "response" => {
                    if let Some(target) = target_top
                        && matches!(target, "extract" | "routing" | "server")
                    {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("web::response must not reference `{}`", segs.join("::")),
                        );
                    }
                }
                "extract" => {
                    if let Some(target) = target_top
                        && matches!(target, "routing" | "server")
                    {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("web::extract must not reference `{}`", segs.join("::")),
                        );
                    }
                }
                "routing" if target_top == Some("server") => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        format!("web::routing must not reference `{}`", segs.join("::")),
                    );
                }
                _ => {}
            }
        }

        if self.pkg_name == "svrkit-db" {
            let target_top = resolve_internal_top_mod(segs, "svrkit_db", self.mod_depth);
            match self.top_mod {
                "shared" => {
                    if let Some(target) = target_top
                        && matches!(target, "pg" | "sqlite")
                    {
                        self.push_err(
                            "Module-Direction",
                            line,
                            format!("db::shared must not reference `{}`", segs.join("::")),
                        );
                    }
                    if first == "sqlx"
                        && matches!(
                            second,
                            "Postgres"
                                | "PgPool"
                                | "PgConnection"
                                | "postgres"
                                | "Sqlite"
                                | "SqlitePool"
                                | "SqliteConnection"
                                | "sqlite"
                        )
                    {
                        self.push_err(
                            "DB-No-Erasure",
                            line,
                            format!(
                                "db::shared must not reference backend `{}`",
                                segs.join("::")
                            ),
                        );
                    }
                }
                "pg" if target_top == Some("sqlite") => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        format!("db::pg must not reference `{}`", segs.join("::")),
                    );
                }
                "sqlite" if target_top == Some("pg") => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        format!("db::sqlite must not reference `{}`", segs.join("::")),
                    );
                }
                _ => {}
            }
        }
    }
}

fn resolve_internal_top_mod<'a>(
    segs: &'a [String],
    crate_ident: &str,
    mod_depth: usize,
) -> Option<&'a str> {
    let first = segs.first().map(String::as_str)?;
    if first == "crate" || first == crate_ident {
        return segs.get(1).map(String::as_str);
    }
    if first == "super" && mod_depth > 0 {
        let super_count = segs.iter().take_while(|s| s.as_str() == "super").count();
        if super_count == mod_depth {
            return segs.get(super_count).map(String::as_str);
        }
    }
    None
}

fn is_bare_string_error_type(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "String" && seg.arguments.is_empty()),
        Type::Reference(tr) => matches!(
            tr.elem.as_ref(),
            Type::Path(tp)
                if tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == "str" && seg.arguments.is_empty())
        ),
        Type::Group(tg) => is_bare_string_error_type(&tg.elem),
        Type::Paren(tp) => is_bare_string_error_type(&tp.elem),
        _ => false,
    }
}

fn flatten_use_tree(tree: &UseTree, mut prefix: Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(&p.tree, prefix, out);
        }
        UseTree::Name(n) => {
            prefix.push(n.ident.to_string());
            out.push(prefix);
        }
        UseTree::Rename(r) => {
            prefix.push(r.ident.to_string());
            out.push(prefix);
        }
        UseTree::Glob(_) => out.push(prefix),
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix.clone(), out);
            }
        }
    }
}

fn check_doc_attr(attr: &Attribute, rel: &Path, errors: &mut Vec<String>) {
    if attr.path().is_ident("doc")
        && let Meta::NameValue(nv) = &attr.meta
        && let Expr::Lit(ExprLit {
            lit: Lit::Str(lit), ..
        }) = &nv.value
    {
        check_neutrality(&lit.value(), rel, lit.span().start().line, "doc", errors);
    }
}

fn check_neutrality(text: &str, rel: &Path, line: usize, kind: &str, errors: &mut Vec<String>) {
    let lower = text.to_ascii_lowercase();
    let loc = rel.display();
    for &term in NEUTRALITY_TERMS {
        if lower.contains(term) {
            errors.push(format!("SK-AR-07: {loc}:{line} ({kind}) contains `{term}`"));
        }
    }
    let bytes = lower.as_bytes();
    let mut off = 0;
    while let Some(pos) = lower.get(off..).and_then(|s| s.find("sport")) {
        let start = off + pos;
        let left_ok = start == 0 || !bytes.get(start - 1).is_some_and(u8::is_ascii_alphanumeric);
        let right_ok = !bytes.get(start + 5).is_some_and(u8::is_ascii_alphanumeric);
        if left_ok && right_ok {
            errors.push(format!(
                "SK-AR-07: {loc}:{line} ({kind}) contains word `sport`"
            ));
            break;
        }
        off = start + 1;
    }
}

fn check_sql_hygiene(
    sql: &str,
    rel: &Path,
    line: usize,
    infra_allowlist: bool,
    is_pg: bool,
    errors: &mut Vec<String>,
) {
    let toks: Vec<&str> = sql.split_whitespace().collect();
    let eq = |idx: usize, w: &str| toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case(w));
    let loc = rel.display();
    let cte_names = extract_cte_names(&toks);

    for i in 0..toks.len() {
        if eq(i, "CREATE") && eq(i + 1, "TABLE") {
            let idx = if eq(i + 2, "IF") && eq(i + 3, "NOT") && eq(i + 4, "EXISTS") {
                i + 5
            } else {
                i + 2
            };
            let Some(raw) = toks.get(idx) else { continue };
            let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ';' | '"' | '`' | ','));
            let bare = cleaned
                .rsplit('.')
                .next()
                .unwrap_or(cleaned)
                .trim_matches('"');
            if infra_allowlist
                && !bare.is_empty()
                && !bare.starts_with('{')
                && !INFRA_TABLES.contains(&bare)
            {
                errors.push(format!("R5: {loc}:{line} infra DB creates `{cleaned}`"));
            }
            if is_pg && !cleaned.contains('.') && !cleaned.starts_with('{') {
                errors.push(format!(
                    "PG-Hygiene: {loc}:{line} bare CREATE TABLE `{cleaned}`"
                ));
            }
            continue;
        }
        if !is_pg {
            continue;
        }

        // ALTER TABLE [IF EXISTS] [ONLY] <table> / DROP TABLE [IF EXISTS] <table>
        if (eq(i, "ALTER") || eq(i, "DROP")) && eq(i + 1, "TABLE") {
            let mut idx = i + 2;
            if eq(idx, "IF") && eq(idx + 1, "EXISTS") {
                idx += 2;
            }
            if eq(i, "ALTER") && eq(idx, "ONLY") {
                idx += 1;
            }
            if let Some(&raw) = toks.get(idx) {
                let kw = if eq(i, "ALTER") {
                    "ALTER TABLE"
                } else {
                    "DROP TABLE"
                };
                check_pg_table_target(raw, kw, &cte_names, rel, line, errors);
            }
            continue;
        }

        // CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] [<idx>] ON [ONLY] <table>
        if eq(i, "CREATE") {
            let idx_pos = if eq(i + 1, "INDEX") {
                Some(i + 1)
            } else if eq(i + 1, "UNIQUE") && eq(i + 2, "INDEX") {
                Some(i + 2)
            } else {
                None
            };
            if let Some(pos) = idx_pos {
                let mut scan = pos + 1;
                while scan < toks.len() && scan <= pos + 8 {
                    if eq(scan, "ON") {
                        let target_idx = if eq(scan + 1, "ONLY") {
                            scan + 2
                        } else {
                            scan + 1
                        };
                        if let Some(&raw) = toks.get(target_idx) {
                            let target = raw.split('(').next().unwrap_or(raw);
                            check_pg_table_target(
                                target,
                                "CREATE INDEX ON",
                                &cte_names,
                                rel,
                                line,
                                errors,
                            );
                        }
                        break;
                    }
                    if toks.get(scan).is_some_and(|t| t.contains(';')) {
                        break;
                    }
                    scan += 1;
                }
                continue;
            }
        }

        // INSERT INTO <table>, DELETE FROM [ONLY] <table>, UPDATE [ONLY] <table>
        if eq(i, "INSERT") && eq(i + 1, "INTO") {
            if let Some(&raw) = toks.get(i + 2) {
                let target = raw.split('(').next().unwrap_or(raw);
                check_pg_table_target(target, "INSERT", &cte_names, rel, line, errors);
            }
            continue;
        }
        if eq(i, "DELETE") && eq(i + 1, "FROM") {
            let target_idx = if eq(i + 2, "ONLY") { i + 3 } else { i + 2 };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "DELETE", &cte_names, rel, line, errors);
            }
            continue;
        }
        if eq(i, "UPDATE") && (i == 0 || !["FOR", "ON", "DO"].iter().any(|w| eq(i - 1, w))) {
            let target_idx = if eq(i + 1, "ONLY") { i + 2 } else { i + 1 };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "UPDATE", &cte_names, rel, line, errors);
            }
            continue;
        }

        // FROM <table> [, <table> ...] / JOIN <table> (excluding DELETE FROM, DISTINCT FROM,
        // EXTRACT(... FROM ...), ROWS FROM (...), LATERAL, subqueries `(`, functions `fn(...)`, CTEs, and prose)
        if eq(i, "FROM") {
            if i > 0 && eq(i - 1, "DELETE") {
                continue;
            }
            if !looks_like_sql_statement(&toks) {
                continue;
            }
            if is_non_table_from_context(&toks, i) {
                continue;
            }
            check_from_clause_targets(&toks, i, &cte_names, rel, line, errors);
            continue;
        }

        if eq(i, "JOIN") {
            if !looks_like_sql_statement(&toks) {
                continue;
            }
            let target_idx = if eq(i + 1, "LATERAL") || eq(i + 1, "ONLY") {
                i + 2
            } else {
                i + 1
            };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "JOIN", &cte_names, rel, line, errors);
            }
        }
    }
}

fn check_from_clause_targets(
    toks: &[&str],
    from_idx: usize,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    let mut paren_depth: i32 = 0;
    let mut expect_target = true;
    let mut idx = from_idx + 1;

    while let Some(&tok) = toks.get(idx) {
        let mut seg_start = 0;
        let mut seg_started_at_zero = paren_depth == 0;

        for (pos, ch) in tok.char_indices() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        if seg_started_at_zero {
                            let seg = tok.get(seg_start..pos).unwrap_or("");
                            let _ = handle_from_segment(
                                seg,
                                &mut expect_target,
                                cte_names,
                                rel,
                                line,
                                errors,
                            );
                        }
                        return;
                    }
                }
                ';' if paren_depth == 0 => {
                    if seg_started_at_zero {
                        let seg = tok.get(seg_start..pos).unwrap_or("");
                        let _ = handle_from_segment(
                            seg,
                            &mut expect_target,
                            cte_names,
                            rel,
                            line,
                            errors,
                        );
                    }
                    return;
                }
                ',' if paren_depth == 0 => {
                    if seg_started_at_zero {
                        let seg = tok.get(seg_start..pos).unwrap_or("");
                        if handle_from_segment(
                            seg,
                            &mut expect_target,
                            cte_names,
                            rel,
                            line,
                            errors,
                        ) {
                            return;
                        }
                    }
                    expect_target = true;
                    seg_start = pos + 1;
                    seg_started_at_zero = true;
                }
                _ => {}
            }
        }

        if seg_started_at_zero {
            let seg = tok.get(seg_start..).unwrap_or("");
            if handle_from_segment(seg, &mut expect_target, cte_names, rel, line, errors) {
                return;
            }
        }
        idx += 1;
    }
}

fn handle_from_segment(
    seg: &str,
    expect_target: &mut bool,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) -> bool {
    if seg.is_empty() {
        return false;
    }
    if is_from_clause_terminator(seg) {
        return true;
    }
    if *expect_target {
        if seg.eq_ignore_ascii_case("ONLY") || seg.eq_ignore_ascii_case("LATERAL") {
            return false;
        }
        check_pg_table_target(seg, "FROM", cte_names, rel, line, errors);
        *expect_target = false;
    }
    false
}

fn is_from_clause_terminator(tok: &str) -> bool {
    let upper = tok.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "WHERE"
            | "JOIN"
            | "LEFT"
            | "RIGHT"
            | "INNER"
            | "OUTER"
            | "CROSS"
            | "FULL"
            | "NATURAL"
            | "GROUP"
            | "ORDER"
            | "HAVING"
            | "LIMIT"
            | "OFFSET"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "FOR"
            | "WINDOW"
            | "RETURNING"
            | "SET"
            | "ON"
            | "USING"
    )
}

fn extract_cte_names(toks: &[&str]) -> BTreeSet<String> {
    let mut ctes = BTreeSet::new();
    let eq = |idx: usize, w: &str| toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case(w));
    let mut i = 0;
    while i < toks.len() {
        if !eq(i, "WITH") {
            i += 1;
            continue;
        }
        let mut cursor = i + 1;
        if eq(cursor, "RECURSIVE") {
            cursor += 1;
        }
        // Parse one or more CTE entries: `<name> [(cols...)] AS [MATERIALIZED | NOT MATERIALIZED] (...)`
        while let Some(&raw_name) = toks.get(cursor) {
            let name_prefix = raw_name.split('(').next().unwrap_or(raw_name);
            let cleaned = clean_sql_ident(name_prefix);
            if cleaned.is_empty() {
                break;
            }
            // Advance past optional column list `(a, b)` attached to or following the CTE name.
            let mut scan = cursor;
            let mut col_depth: i32 = 0;
            for ch in raw_name.chars() {
                if ch == '(' {
                    col_depth += 1;
                } else if ch == ')' {
                    col_depth -= 1;
                }
            }
            scan += 1;
            while col_depth > 0 {
                let Some(&t) = toks.get(scan) else { break };
                for ch in t.chars() {
                    if ch == '(' {
                        col_depth += 1;
                    } else if ch == ')' {
                        col_depth -= 1;
                    }
                }
                scan += 1;
            }
            if col_depth == 0 && toks.get(scan).is_some_and(|t| t.starts_with('(')) {
                while let Some(&t) = toks.get(scan) {
                    for ch in t.chars() {
                        if ch == '(' {
                            col_depth += 1;
                        } else if ch == ')' {
                            col_depth -= 1;
                        }
                    }
                    scan += 1;
                    if col_depth <= 0 {
                        break;
                    }
                }
            }
            if !eq(scan, "AS") {
                break;
            }
            scan += 1;
            if eq(scan, "NOT") && eq(scan + 1, "MATERIALIZED") {
                scan += 2;
            } else if eq(scan, "MATERIALIZED") {
                scan += 1;
            }
            if !toks.get(scan).is_some_and(|t| t.starts_with('(')) {
                break;
            }
            ctes.insert(cleaned.to_ascii_lowercase());

            // Skip balanced CTE body `(...)` and check for trailing `,` for another CTE.
            let mut body_depth: i32 = 0;
            let mut has_next_cte = false;
            while let Some(&t) = toks.get(scan) {
                for ch in t.chars() {
                    if ch == '(' {
                        body_depth += 1;
                    } else if ch == ')' {
                        body_depth -= 1;
                    }
                }
                scan += 1;
                if body_depth <= 0 {
                    if t.ends_with(',') {
                        has_next_cte = true;
                    } else if toks.get(scan).is_some_and(|next| *next == ",") {
                        has_next_cte = true;
                        scan += 1;
                    }
                    break;
                }
            }
            cursor = scan;
            if !has_next_cte {
                break;
            }
        }
        i = cursor.max(i + 1);
    }
    ctes
}

fn looks_like_sql_statement(toks: &[&str]) -> bool {
    toks.iter().any(|t| {
        let stripped = t.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'));
        stripped.eq_ignore_ascii_case("SELECT")
            || stripped.eq_ignore_ascii_case("UPDATE")
            || stripped.eq_ignore_ascii_case("WITH")
            || stripped.eq_ignore_ascii_case("INSERT")
            || stripped.eq_ignore_ascii_case("DELETE")
    })
}

fn is_non_table_from_context(toks: &[&str], from_idx: usize) -> bool {
    if let Some(prev_raw) = from_idx.checked_sub(1).and_then(|idx| toks.get(idx)) {
        let prev = prev_raw.trim_matches(|c: char| matches!(c, '(' | ')' | ','));
        // `IS [NOT] DISTINCT FROM`, `ROWS FROM (...)`
        if prev.eq_ignore_ascii_case("DISTINCT") || prev.eq_ignore_ascii_case("ROWS") {
            return true;
        }
        // `EXTRACT(EPOCH FROM ...)` / `EXTRACT(DAY FROM ...)`
        if let Some(prev2) = from_idx.checked_sub(2).and_then(|idx| toks.get(idx))
            && prev2.to_ascii_uppercase().starts_with("EXTRACT(")
        {
            return true;
        }
        if prev.to_ascii_uppercase().starts_with("EXTRACT(") {
            return true;
        }
    }
    false
}

fn clean_sql_ident(raw: &str) -> &str {
    raw.trim_matches(|c: char| matches!(c, '(' | ')' | ';' | ',' | '"'))
}

fn check_pg_table_target(
    raw: &str,
    kw: &str,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    // Subqueries `(SELECT ...)` or function calls `unnest(...)` / `generate_series(...)` or placeholders `$1` / `{table}`
    if raw.starts_with('(') || raw.starts_with('$') || raw.starts_with('{') || raw.contains('(') {
        return;
    }
    let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ')' | ';' | ','));
    if cleaned.is_empty() || cleaned.contains('.') || cleaned.starts_with('{') {
        return;
    }
    let unquoted = cleaned.trim_matches('"');
    if unquoted.is_empty() {
        return;
    }
    let lower = unquoted.to_ascii_lowercase();
    // Skip SQL keywords that may follow FROM/JOIN in expressions (`FROM LATERAL`, `FROM ROWS`, `FROM VALUES`, etc.)
    if matches!(
        lower.as_str(),
        "lateral"
            | "rows"
            | "values"
            | "unnest"
            | "only"
            | "current_timestamp"
            | "current_date"
            | "current_user"
            | "default"
            | "null"
            | "true"
            | "false"
            | "now"
    ) {
        return;
    }
    if cte_names.contains(&lower) {
        return;
    }
    let is_ident = cleaned
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'"'));
    if is_ident {
        errors.push(format!(
            "PG-Hygiene: {}:{} bare `{kw}` target `{cleaned}`",
            rel.display(),
            line
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn run_sql_hygiene(sql: &str) -> Vec<String> {
        let mut errors = Vec::new();
        check_sql_hygiene(
            sql,
            Path::new("crates/db/src/pg/test.rs"),
            1,
            true,
            true,
            &mut errors,
        );
        errors
    }

    fn audit_snippet(pkg_name: &str, rel_src: &str, src: &str) -> Vec<String> {
        let parsed = syn::parse_file(src).expect("valid rust snippet");
        let rel_src_path = Path::new(rel_src);
        let rel_root = Path::new(rel_src);
        let mut errors = Vec::new();
        if rel_src_path.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
            check_g2_thin_mod(rel_root, &parsed, &mut errors);
            check_mod_no_dual_leaf_export(rel_root, &parsed, &mut errors);
        }
        if rel_src_path == Path::new("lib.rs") {
            check_single_import_path(pkg_name, rel_root, &parsed, &mut errors);
        }
        check_test_module_declarations(rel_root, &parsed, &mut errors);

        let mut pub_field_configs = Vec::new();
        let mut pub_enum_configs = Vec::new();
        let mut visitor = FileAuditor {
            pkg_name,
            top_mod: top_module_name(rel_src_path),
            mod_depth: module_depth(rel_src_path),
            rel_path: rel_root,
            is_pure: false,
            is_core: pkg_name == "svrkit-core",
            is_infra_db: pkg_name == "svrkit-db",
            is_pg_hygiene: pkg_name == "svrkit-db" && top_module_name(rel_src_path) == "pg",
            pub_field_configs: &mut pub_field_configs,
            pub_enum_configs: &mut pub_enum_configs,
            errors: &mut errors,
        };
        for item in &parsed.items {
            if has_cfg_test_attr(item) {
                continue;
            }
            visitor.visit_item(item);
        }
        errors
    }

    #[test]
    fn sql_hygiene_rejects_bare_pg_targets() {
        for bad in [
            "SELECT * FROM orders",
            "SELECT a.id FROM app.orders a JOIN outbox_jobs j ON j.id = a.id",
            "SELECT * FROM \"app\".orders a, bare_table b WHERE a.id = b.id",
            "SELECT * FROM \"app\".orders,bare_table",
            "SELECT * FROM app.orders,bare_table WHERE true",
            "SELECT * FROM {table},bare_no_space;",
            "SELECT * FROM {table} a, bare_second b",
            "SELECT * FROM (SELECT 1) sub, bare_after_sub b",
            "ALTER TABLE outbox_jobs ADD COLUMN x INT",
            "ALTER TABLE IF EXISTS ONLY outbox_jobs DROP COLUMN x",
            "DROP TABLE outbox_jobs",
            "DROP TABLE IF EXISTS orders",
            "CREATE INDEX idx_orders ON outbox_jobs (created_at)",
            "CREATE INDEX idx_orders ON orders(id)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_dedup ON outbox_jobs (topic, dedup_key)",
            "CREATE UNIQUE INDEX idx_dedup ON outbox_jobs(topic, dedup_key)",
            "INSERT INTO outbox_jobs (id) VALUES ($1)",
            "INSERT INTO orders(id) VALUES ($1)",
            "DELETE FROM outbox_jobs WHERE id = $1",
            "UPDATE outbox_jobs SET status = 'pending'",
            // Without WITH, `), bare AS (` must NOT be treated as a CTE.
            "SELECT * FROM (SELECT 1), bare AS (SELECT 2)",
        ] {
            let errs = run_sql_hygiene(bad);
            assert!(
                errs.iter().any(|e| e.contains("PG-Hygiene:")),
                "expected PG-Hygiene error for `{bad}`, got {errs:?}"
            );
        }
    }

    #[test]
    fn sql_hygiene_allows_qualified_tables_ctes_catalog_and_sql_expressions() {
        for good in [
            "WITH due AS (SELECT job_id FROM {table} FOR UPDATE SKIP LOCKED) UPDATE {table} AS t SET status = 'leased' FROM due WHERE t.job_id = due.job_id",
            "WITH cte(x) AS (SELECT 1 FROM {table}) SELECT * FROM cte",
            "WITH cte (x, y) AS MATERIALIZED (SELECT 1, 2 FROM {table}) SELECT * FROM cte",
            "WITH first_cte AS (SELECT 1), second_cte AS (SELECT 2) SELECT * FROM first_cte JOIN second_cte ON true",
            "SELECT 1 FROM pg_catalog.pg_class r JOIN pg_catalog.pg_namespace s ON s.oid = r.relnamespace",
            "SELECT count(*) FROM pg_catalog.unnest($1::text[]) AS s(name)",
            "SELECT count(*) FROM ROWS FROM (pg_catalog.unnest($1::text[])) AS r(name)",
            "SELECT EXTRACT(EPOCH FROM created_at) FROM {table} WHERE a IS DISTINCT FROM b",
            "SELECT * FROM {table} a, pg_catalog.pg_class b WHERE a.id = b.oid",
            "SELECT * FROM {table},pg_catalog.pg_class WHERE true",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup ON {table} (topic, dedup_key)",
            "CREATE INDEX idx_q ON \"app\".\"orders\"(id)",
            "INSERT INTO \"app\".\"orders\"(id) VALUES ($1)",
            "ALTER TABLE IF EXISTS {table} ADD COLUMN x INT",
            "DROP TABLE IF EXISTS \"app\".\"outbox_jobs\"",
            "SELECT * FROM (SELECT 1) AS sub",
            "failed to read response from upstream server",
        ] {
            let errs = run_sql_hygiene(good);
            assert!(
                errs.is_empty(),
                "expected no PG-Hygiene error for `{good}`, got {errs:?}"
            );
        }
    }

    #[test]
    fn module_direction_catches_super_and_crate_name_bypasses() {
        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "use super::super::layer::RequestContext;",
        );
        assert!(
            errs.iter().any(|e| e.contains("Module-Direction:")),
            "expected super:: bypass error, got {errs:?}"
        );

        // Inline nested mod increases depth: inside `protocol/problem.rs::inner`, `super::super`
        // points to `protocol`, while `super::super::super::layer` reaches `crate::layer`.
        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "mod inner { use super::super::super::layer::RequestContext; }",
        );
        assert!(
            errs.iter().any(|e| e.contains("Module-Direction:")),
            "expected inline mod super::super::super:: bypass error, got {errs:?}"
        );

        // Inside inline mod, `super::super::layer` stays inside `protocol::layer` (not crate root).
        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "mod inner { use super::super::layer::LocalHelper; }",
        );
        assert!(
            errs.is_empty(),
            "expected inline mod super::super:: to stay within top_mod, got {errs:?}"
        );

        // Excessive `super::` beyond crate root does not misclassify an inner segment.
        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "use super::super::super::layer::NotCrateRoot;",
        );
        assert!(
            errs.is_empty(),
            "expected super_count > mod_depth not to match crate root, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "response/api_error.rs",
            "use svrkit_web::extract::Json; use super::super::routing::HttpPolicyConfig;",
        );
        assert!(
            errs.iter()
                .filter(|e| e.contains("Module-Direction:"))
                .count()
                >= 2,
            "expected response -> extract/routing errors, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "extract/auth.rs",
            "use crate::routing::HttpPolicyConfig;",
        );
        assert!(
            errs.iter().any(|e| e.contains("Module-Direction:")),
            "expected extract -> routing error, got {errs:?}"
        );

        // #[cfg(test)] in extract referencing routing remains allowed.
        let errs = audit_snippet(
            "svrkit-web",
            "extract/auth.rs",
            "#[cfg(test)] mod tests { use crate::routing::HttpPolicyConfig; }",
        );
        assert!(
            errs.is_empty(),
            "expected cfg(test) to be exempt, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-db",
            "pg/outbox.rs",
            "use super::super::sqlite::SqliteError; use svrkit_db::sqlite::SqlitePoolHandle;",
        );
        assert!(
            errs.iter()
                .filter(|e| e.contains("Module-Direction:"))
                .count()
                >= 2,
            "expected pg -> sqlite errors, got {errs:?}"
        );

        // Within same top_mod (`super::foo` at depth 2 stays inside `pg`) is allowed.
        let errs = audit_snippet("svrkit-db", "pg/outbox.rs", "use super::error::PgError;");
        assert!(
            errs.is_empty(),
            "expected intra-module super:: to pass, got {errs:?}"
        );
    }

    #[test]
    fn svrkit_web_forbids_middleware_from_fn() {
        let errs = audit_snippet(
            "svrkit-web",
            "routing/router.rs",
            "use axum::middleware::from_fn; fn f() { let _ = axum::middleware::from_fn_with_state; }",
        );
        assert!(
            errs.iter()
                .filter(|e| e.contains("No-Middleware-FromFn:"))
                .count()
                >= 2,
            "expected No-Middleware-FromFn errors, got {errs:?}"
        );
    }

    #[test]
    fn single_import_path_blocks_dual_leaf_mod_and_root_pub_mod() {
        let errs = audit_snippet(
            "svrkit-web",
            "response/mod.rs",
            "pub mod api_error; pub use api_error::ApiError;",
        );
        assert!(
            errs.iter().any(|e| e.contains("Single-Import-Path:")),
            "expected dual leaf mod error, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "response/mod.rs",
            "mod api_error; pub use api_error::ApiError;",
        );
        assert!(
            errs.is_empty(),
            "expected private leaf mod + pub use to pass, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-http-client",
            "lib.rs",
            "pub mod oidc; pub mod transport;",
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("must keep `transport` private")),
            "expected root single-path error for transport, got {errs:?}"
        );
        assert!(
            !errs.iter().any(|e| e.contains("`oidc`")),
            "oidc should remain allowed as pub mod, got {errs:?}"
        );
    }

    #[test]
    fn non_cfg_test_module_declaration_is_rejected() {
        let errs = audit_snippet("svrkit-web", "server/mod.rs", "mod tests;");
        assert!(
            errs.iter().any(|e| e.contains("Test-Module-Gate:")),
            "expected Test-Module-Gate error for bare `mod tests;`, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "layer/rate_limit.rs",
            "pub mod rate_limit_tests;",
        );
        assert!(
            errs.iter().any(|e| e.contains("Test-Module-Gate:")),
            "expected Test-Module-Gate error for bare `pub mod rate_limit_tests;`, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "layer/rate_limit.rs",
            r#"#[path = "foo_tests.rs"] mod sneaky;"#,
        );
        assert!(
            errs.iter().any(|e| e.contains("Test-Module-Gate:")),
            "expected Test-Module-Gate error for #[path = \"foo_tests.rs\"] mod sneaky;, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "layer/rate_limit.rs",
            r#"#[path = "sub/tests.rs"] pub mod hidden;"#,
        );
        assert!(
            errs.iter().any(|e| e.contains("Test-Module-Gate:")),
            "expected Test-Module-Gate error for #[path = \"sub/tests.rs\"] pub mod hidden;, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "layer/rate_limit.rs",
            r#"#[cfg(test)] #[path = "foo_tests.rs"] mod sneaky;"#,
        );
        assert!(
            errs.is_empty(),
            "expected #[cfg(test)] #[path = \"foo_tests.rs\"] mod sneaky; to pass, got {errs:?}"
        );

        let errs = audit_snippet("svrkit-web", "server/mod.rs", "#[cfg(test)] mod tests;");
        assert!(
            errs.is_empty(),
            "expected #[cfg(test)] mod tests; to pass, got {errs:?}"
        );
    }
}
