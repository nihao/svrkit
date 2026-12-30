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
            }
            if rel_src == Path::new("lib.rs") {
                check_single_import_path(rel_root, parsed, &mut errors);
            }

            let top_mod = top_module_name(rel_src);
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

fn check_single_import_path(rel_root: &Path, parsed: &syn::File, errors: &mut Vec<String>) {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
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
            match self.top_mod {
                "protocol" => {
                    if first == "crate"
                        && matches!(
                            second,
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
                    if first == "crate"
                        && matches!(second, "extract" | "response" | "server" | "routing")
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
                "extract" | "response" | "routing" if first == "crate" && second == "server" => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        format!("web::{} must not reference `crate::server`", self.top_mod),
                    );
                }
                _ => {}
            }
        }

        if self.pkg_name == "svrkit-db" {
            match self.top_mod {
                "shared" => {
                    if first == "crate" && matches!(second, "pg" | "sqlite") {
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
                "pg" if first == "crate" && second == "sqlite" => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        "db::pg must not reference `crate::sqlite`",
                    );
                }
                "sqlite" if first == "crate" && second == "pg" => {
                    self.push_err(
                        "Module-Direction",
                        line,
                        "db::sqlite must not reference `crate::pg`",
                    );
                }
                _ => {}
            }
        }
    }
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
    for i in 0..toks.len() {
        if eq(i, "CREATE") && eq(i + 1, "TABLE") {
            let idx = if eq(i + 2, "IF") { i + 5 } else { i + 2 };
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
        let target = if (eq(i, "INSERT") && eq(i + 1, "INTO"))
            || (eq(i, "DELETE") && eq(i + 1, "FROM"))
        {
            toks.get(i + 2).copied()
        } else if eq(i, "UPDATE") && (i == 0 || !["FOR", "ON", "DO"].iter().any(|w| eq(i - 1, w))) {
            toks.get(i + 1).copied()
        } else {
            None
        };
        if let Some(raw) = target {
            let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ';' | ','));
            let is_ident = cleaned
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'"'));
            if !cleaned.is_empty()
                && !cleaned.contains('.')
                && !cleaned.starts_with('{')
                && is_ident
            {
                let kw = toks.get(i).copied().unwrap_or("").to_ascii_uppercase();
                errors.push(format!(
                    "PG-Hygiene: {loc}:{line} bare `{kw}` target `{cleaned}`"
                ));
            }
        }
    }
}
