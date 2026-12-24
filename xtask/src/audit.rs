//! AST-based source audits for `SK-AR-02` (pure-core zero side effects) and `SK-AR-07`
//! (library production product-neutrality), powered by `syn` 2 (`full` + `visit`).
//!
//! All production audits skip `#[cfg(test)]` items/files, comments, and `#[doc = ...]` doc comments.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use proc_macro2::{Ident, Spacing, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, ExprPath, Field, ForeignItem, ImplItem, Item, ItemExternCrate, ItemUse,
    Lit, LitByteStr, LitCStr, LitStr, Macro, Meta, MetaList, Path as SynPath, Stmt, Token,
    TraitItem, Type, UseTree, Variant,
};

const FORBIDDEN_PURE_CRATES: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower_http",
    "reqwest",
    "rusqlite",
    "sqlx",
    "rmcp",
];

const FORBIDDEN_STD_PREFIXES: &[(&str, &str)] = &[("std", "fs"), ("std", "net"), ("std", "env")];

const FORBIDDEN_CLOCK_TYPES: &[&str] = &["SystemTime", "Instant"];

const FORBIDDEN_PRODUCT_WORDS: &[&str] = &["sport", "bytron", "tproject"];

pub fn verify_pure_core_sources(root: &Path) -> Result<(), String> {
    for path in collect_library_rs_files(root)? {
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if !is_pure_core_source_path(rel) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", rel.display()))?;
        audit_pure_core_source(rel, &raw)?;
    }
    Ok(())
}

pub fn verify_product_neutrality(root: &Path) -> Result<(), String> {
    for path in collect_library_rs_files(root)? {
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if is_test_source_path(rel) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", rel.display()))?;
        audit_product_neutrality_source(rel, &raw)?;
    }
    Ok(())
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

pub fn is_pure_core_source_path(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();

    match parts.as_slice() {
        ["crates", "core" | "auth", "src", ..] => return true,
        ["crates", "http", "src", "protocol", ..] => return true,
        ["crates", "http", "src", "protocol.rs"] => return true,
        _ => {}
    }

    matches!(
        rel.file_name().and_then(|n| n.to_str()),
        Some("pure.rs" | "model.rs")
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

fn collect_library_rs_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let root_src = root.join("src");
    if root_src.is_dir() {
        collect_rs_recursive(&root_src, &mut files)?;
    }
    let crates_dir = root.join("crates");
    if crates_dir.is_dir() {
        let entries =
            fs::read_dir(&crates_dir).map_err(|err| format!("failed to read `crates/`: {err}"))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("failed to inspect `crates/` entry: {err}"))?;
            let crate_src = entry.path().join("src");
            if crate_src.is_dir() {
                collect_rs_recursive(&crate_src, &mut files)?;
            }
        }
    }
    files.sort();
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

// ---------- Shared AST attribute helpers ----------

fn is_doc_attr(attr: &Attribute) -> bool {
    attr.path().is_ident("doc")
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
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

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Item(i) => item_attrs(i),
        Stmt::Expr(e, _) => expr_attrs(e),
        Stmt::Macro(m) => &m.attrs,
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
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
        if self.violation.is_some() || segs.is_empty() {
            return;
        }
        let first = segs[0].as_str();
        if (allow_single_crate || segs.len() >= 2) && FORBIDDEN_PURE_CRATES.contains(&first) {
            self.fail(format!(
                "forbidden pure-core crate reference `{}`",
                segs.join("::")
            ));
            return;
        }
        if segs.len() >= 2 && self.std_aliases.contains(first) {
            let second = segs[1].as_str();
            if FORBIDDEN_STD_PREFIXES
                .iter()
                .any(|&(_, module)| module == second)
            {
                self.fail(format!("forbidden pure-core reference `{first}::{second}`"));
                return;
            }
        }
        for pair in segs.windows(2) {
            if self.clock_aliases.contains(&pair[0]) && pair[1] == "now" {
                self.fail(format!(
                    "forbidden pure-core wall/monotonic clock call `{}::now`",
                    pair[0]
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
        while i < items.len() && self.violation.is_none() {
            match &items[i] {
                TokenTree::Group(group) => {
                    self.scan_token_stream_paths(group.stream());
                    i += 1;
                }
                TokenTree::Ident(ident) => {
                    let leading_colon =
                        i >= 2 && is_joint_colon(&items[i - 2]) && is_colon(&items[i - 1]);
                    let mut chain = vec![ident.to_string()];
                    i += 1;
                    while i + 2 < items.len()
                        && is_joint_colon(&items[i])
                        && is_colon(&items[i + 1])
                    {
                        if let TokenTree::Ident(next) = &items[i + 2] {
                            chain.push(next.to_string());
                            i += 3;
                        } else {
                            break;
                        }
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
            let prev = chars[idx - 1];
            let curr = chars[idx];
            let next = chars.get(idx + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_digit() && curr.is_ascii_alphabetic())
                || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()));
            if boundary {
                words.push(
                    chars[start..idx]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                start = idx;
            }
        }
        words.push(
            chars[start..]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase(),
        );
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_core_path_matcher_covers_core_auth_protocol_pure_model_and_excludes_tests() {
        for included in [
            "crates/core/src/lib.rs",
            "crates/auth/src/decision.rs",
            "crates/http/src/protocol.rs",
            "crates/http/src/protocol/mod.rs",
            "crates/http/src/protocol/headers.rs",
            "crates/storage/src/pure.rs",
            "crates/client/src/model.rs",
        ] {
            assert!(
                is_pure_core_source_path(Path::new(included)),
                "expected pure-core match for `{included}`"
            );
        }

        for excluded in [
            "crates/http/src/lib.rs",
            "crates/http/src/admission.rs",
            "crates/http/src/protocol/tests.rs",
            "crates/core/src/tests.rs",
            "crates/core/src/tests/helpers.rs",
            "crates/auth/src/jwt_test.rs",
            "crates/testing/src/lib.rs",
        ] {
            assert!(
                !is_pure_core_source_path(Path::new(excluded)),
                "expected non-pure or test exclusion for `{excluded}`"
            );
        }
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
            audit_product_neutrality_source(Path::new("crates/client/src/lib.rs"), clean).is_ok()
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
                audit_product_neutrality_source(Path::new("crates/core/src/lib.rs"), leak).is_err(),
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
        assert!(audit_pure_core_source(Path::new("crates/core/src/lib.rs"), clean).is_ok());

        // File-level `#![cfg(test)]` is skipped completely.
        let cfg_test_file = r#"
            #![cfg(test)]
            fn helper() { let _ = std::env::var("HOME"); }
        "#;
        assert!(
            audit_pure_core_source(Path::new("crates/core/src/helper.rs"), cfg_test_file).is_ok()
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
            "#[tokio::main] async fn main() {}",
            "#[cfg(not(test))] pub fn prod_clock() { let _ = std::time::Instant::now(); }",
            "#[cfg(any(test, feature = \"extra\"))] pub fn dual() { let _ = std::net::TcpListener::bind(\"0:0\"); }",
        ] {
            assert!(
                audit_pure_core_source(Path::new("crates/http/src/protocol/check.rs"), violation)
                    .is_err(),
                "expected pure-core AST violation for `{violation}`"
            );
        }
    }
}
