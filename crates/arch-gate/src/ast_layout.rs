//! Layout, module hygiene, single-import-path, test-module gate, and SLOC/line-limit AST checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, UseTree};

use crate::error::GateError;

/// Production SLOC and physical line thresholds for non-test `.rs` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineLimits {
    /// Maximum production SLOC per non-test file (excluding `#[cfg(test)]` items and `#[doc]` attrs).
    pub max_prod_sloc: Option<usize>,
    /// Maximum physical lines per non-test file (encouraging `<name>_tests.rs` splits).
    pub max_physical_lines: Option<usize>,
}

impl Default for LineLimits {
    fn default() -> Self {
        Self {
            max_prod_sloc: Some(1_100),
            max_physical_lines: Some(1_200),
        }
    }
}

/// Configuration for single-import-path and duplicate `pub const` audits.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SingleImportPathConfig {
    /// Reject duplicate `pub use` symbol exports in `lib.rs` under the same `#[cfg(...)]`.
    pub check_root_duplicates: bool,
    /// Reject `mod.rs` files that declare `pub mod <leaf>;` while also re-exporting from `<leaf>`.
    pub check_mod_dual_leaf_export: bool,
    /// Reject duplicate `pub const` names across a crate (optionally partitioned by top module).
    pub check_duplicate_pub_consts: bool,
    /// Reject cross-module `pub use crate::...` outside `lib.rs`.
    pub forbid_cross_module_pub_use_crate: bool,
    /// Reject cross-crate `pub use <prefix>...` for crate path prefixes (for example `["svrkit_"]`).
    pub forbidden_cross_crate_reexport_prefixes: Vec<String>,
    /// Crates whose `lib.rs` must keep all submodules private except the listed `pub mod` names.
    pub root_single_path_crates: BTreeMap<String, Vec<String>>,
    /// Per-package top-level modules that receive isolated `pub const` buckets (for example
    /// `svrkit-db` -> `["pg", "sqlite"]`).
    pub const_bucket_top_mods: BTreeMap<String, Vec<String>>,
    /// Packages exempt from single-import-path and duplicate-const checks.
    pub exempt_packages: Vec<String>,
}

impl Default for SingleImportPathConfig {
    fn default() -> Self {
        Self {
            check_root_duplicates: true,
            check_mod_dual_leaf_export: true,
            check_duplicate_pub_consts: true,
            forbid_cross_module_pub_use_crate: true,
            forbidden_cross_crate_reexport_prefixes: Vec::new(),
            root_single_path_crates: BTreeMap::new(),
            const_bucket_top_mods: BTreeMap::new(),
            exempt_packages: Vec::new(),
        }
    }
}

/// Extract the top-level module name from a path relative to `src/`.
#[must_use]
pub fn top_module_name(rel_src: &Path) -> &str {
    rel_src
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .map(|s| s.strip_suffix(".rs").unwrap_or(s))
        .unwrap_or("")
}

/// Compute module nesting depth relative to crate root (`lib.rs`/`main.rs` = 0, `foo.rs`/`foo/mod.rs` = 1).
#[must_use]
pub fn module_depth(rel_src: &Path) -> usize {
    let s = rel_src.to_string_lossy().replace('\\', "/");
    let stem = s.strip_suffix(".rs").unwrap_or(&s);
    if matches!(stem, "lib" | "main") {
        return 0;
    }
    let stem = stem.strip_suffix("/mod").unwrap_or(stem);
    stem.split('/').filter(|part| !part.is_empty()).count()
}

/// Resolve a path segment slice (`crate::...`, `<crate_ident>::...`, or `super::...`) to the
/// target top-level module inside the same crate, accounting for inline `mod` nesting depth.
#[must_use]
pub fn resolve_internal_top_mod<'a>(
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

/// G7 single module layout check: reject `<topic>.rs` coexisting with `<topic>/` in the same directory.
pub fn check_g7_dual_layout(
    root: &Path,
    dir: &Path,
    errors: &mut Vec<String>,
) -> Result<(), GateError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut dirs = BTreeSet::new();
    let mut rs_stems = BTreeSet::new();
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| GateError::io(dir, err))? {
        let path = entry.map_err(|err| GateError::io(dir, err))?.path();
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

/// G2 thin `mod.rs` check: reject any non-test item other than `mod <name>;` and `use`/`pub use`.
pub fn check_g2_thin_mod(rel_root: &Path, parsed: &syn::File, errors: &mut Vec<String>) {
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

/// Reject duplicate `pub const` definitions within the same `(bucket, cfg_signature, name)`.
pub fn check_duplicate_pub_consts(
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

/// Audit `lib.rs` for duplicate `pub use` exports and root single-path private submodule contracts.
pub fn check_single_import_path(
    pkg_name: &str,
    rel_root: &Path,
    parsed: &syn::File,
    config: &SingleImportPathConfig,
    errors: &mut Vec<String>,
) {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    let allowed_pub_mods = config.root_single_path_crates.get(pkg_name);

    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        if let Some(allowed) = allowed_pub_mods
            && let Item::Mod(m) = item
            && matches!(m.vis, syn::Visibility::Public(_))
        {
            let mod_name = m.ident.to_string();
            if !allowed.iter().any(|a| a == &mod_name) {
                errors.push(format!(
                    "Single-Import-Path: {}:{} `{pkg_name}` must keep `{mod_name}` private (root single-path export contract)",
                    rel_root.display(),
                    m.ident.span().start().line
                ));
            }
        }
        if !config.check_root_duplicates {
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

/// Reject `mod.rs` files that declare `pub mod <leaf>;` while also `pub use <leaf>::...`.
pub fn check_mod_no_dual_leaf_export(
    rel_root: &Path,
    parsed: &syn::File,
    errors: &mut Vec<String>,
) {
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

/// Reject external `mod tests;`, `mod *_tests;`, or `#[path = ".../tests.rs"]` declarations that
/// are not guarded by `#[cfg(test)]`.
pub fn check_test_module_declarations(
    rel_root: &Path,
    parsed: &syn::File,
    errors: &mut Vec<String>,
) {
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

/// Normalize all `#[cfg(...)]` attributes on an item into a deterministic key.
#[must_use]
pub fn cfg_signature(attrs: &[Attribute]) -> String {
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

/// Flatten a nested `syn::UseTree` into individual segment vectors.
pub fn flatten_use_tree(tree: &UseTree, mut prefix: Vec<String>, out: &mut Vec<Vec<String>>) {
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

/// Extract attributes from any `syn::Item`.
#[must_use]
pub fn item_attrs(item: &Item) -> &[Attribute] {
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

/// Return `true` when `item` carries a `#[cfg(test)]` (or compound `cfg(..., test, ...)`) attribute.
#[must_use]
pub fn has_cfg_test_attr(item: &Item) -> bool {
    item_attrs(item).iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let compact: String = attr
            .meta
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        compact.contains("(test)")
            || compact.contains("(test,")
            || compact.contains(",test)")
            || compact.contains(",test,")
    })
}

/// Return the 1-based starting line number of the first token of `item`.
#[must_use]
pub fn item_first_line(item: &Item) -> usize {
    item.to_token_stream()
        .into_iter()
        .next()
        .map_or(1, |tt| tt.span().start().line)
}

/// Record all distinct production source line numbers occupied by `item` (stripping `#[doc]`).
pub fn collect_sloc_lines(item: &Item, lines: &mut BTreeSet<usize>) {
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
