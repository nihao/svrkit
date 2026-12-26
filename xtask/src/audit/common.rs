//! Shared file discovery, path parsing, and `syn` AST attribute helpers for `xtask::audit`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use proc_macro2::{Spacing, TokenTree};
use syn::punctuated::Punctuated;
use syn::{Attribute, Expr, ForeignItem, ImplItem, Item, Meta, Stmt, Token, TraitItem, Visibility};

use crate::dag::CargoMetadata;

pub(crate) fn audit_matching_sources<M, A, R>(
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

pub(crate) fn read_source_file(path: &Path, rel: &Path) -> Result<String, String> {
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

pub(crate) fn path_components(rel: &Path) -> Vec<&str> {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect()
}

pub(crate) fn strip_workspace_prefix(root: &Path, path: &Path) -> PathBuf {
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
pub(crate) fn split_crate_src_path<'a>(parts: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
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

pub(crate) fn is_public(vis: &Visibility) -> bool {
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

pub(crate) fn is_colon(tt: &TokenTree) -> bool {
    matches!(tt, TokenTree::Punct(p) if p.as_char() == ':')
}

pub(crate) fn is_joint_colon(tt: &TokenTree) -> bool {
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

pub(crate) use skip_cfg_test_and_doc;
