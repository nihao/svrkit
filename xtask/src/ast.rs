//! AST audits: `SK-AR-02` purity, core/DB protocol isolation, `R5` DDL allowlist,
//! PG `<schema>.` hygiene, `SK-AR-07` product neutrality (tokens + doc comments), and `<= 1,100` SLOC.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, Path as SynPath, UseTree};

use crate::arch::{
    CargoMetadata, SvrkitMetadata, collect_files_with_ext, finish, package_meta, workspace_packages,
};

const MAX_PROD_SLOC: usize = 1_100;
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
    "svrkit_http",
    "svrkit_axum",
    "axum",
    "ProblemDetails",
    "ProblemPolicy",
    "IdempotencyMismatchPolicy",
    "StatusCode",
];
const INFRA_TABLES: &[&str] = &[
    "_schema_migrations",
    "idempotency_receipts",
    "outbox_jobs",
    "audit_log_entries",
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
        let Some(meta) = package_meta(pkg) else {
            continue;
        };
        if meta.role.as_deref() == Some("tooling") {
            continue;
        }
        let Some(crate_dir) = pkg.manifest_path.parent() else {
            continue;
        };
        let src_dir = crate_dir.join("src");
        let mut rs_files = Vec::new();
        collect_files_with_ext(&src_dir, "rs", &mut rs_files)?;
        let is_core = pkg.name == "svrkit-core";
        let is_infra_db = matches!(pkg.name.as_str(), "svrkit-pg" | "svrkit-sqlite");
        let is_pg_hygiene = matches!(
            pkg.name.as_str(),
            "svrkit-pg" | "svrkit-iam" | "svrkit-ledger" | "svrkit-payment" | "svrkit-workflow"
        );

        for file in rs_files {
            if file.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
                continue;
            }
            let rel_src = file.strip_prefix(&src_dir).unwrap_or(&file);
            let rel_root = file.strip_prefix(root).unwrap_or(&file);
            let content = fs::read_to_string(&file)
                .map_err(|e| format!("read {}: {e}", rel_root.display()))?;
            let parsed = syn::parse_file(&content)
                .map_err(|e| format!("parse {}: {e}", rel_root.display()))?;
            for attr in &parsed.attrs {
                check_doc_attr(attr, rel_root, &mut errors);
            }
            let mut sloc = BTreeSet::new();
            let mut visitor = FileAuditor {
                rel_path: rel_root,
                is_pure: is_module_pure(meta, rel_src),
                is_core,
                is_infra_db,
                is_pg_hygiene,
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
        }
    }
    finish(errors)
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
    rel_path: &'a Path,
    is_pure: bool,
    is_core: bool,
    is_infra_db: bool,
    is_pg_hygiene: bool,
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
            self.errors.push(format!(
                "SK-AR-02: {}:{} pure file uses `{name}`",
                self.rel_path.display(),
                line
            ));
        }
        if self.is_core && CORE_FORBIDDEN.contains(&name.as_str()) {
            self.errors.push(format!(
                "Core-Isolation: {}:{} uses `{name}`",
                self.rel_path.display(),
                line
            ));
        }
        if self.is_infra_db && DB_FORBIDDEN.contains(&name.as_str()) {
            self.errors.push(format!(
                "DB-Isolation: {}:{} uses `{name}`",
                self.rel_path.display(),
                line
            ));
        }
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
        for segs in paths {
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
        self.scan_macro_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

impl FileAuditor<'_> {
    fn audit_str_lit(&mut self, val: &str, line: usize) {
        check_neutrality(val, self.rel_path, line, "literal", self.errors);
        if self.is_infra_db || self.is_pg_hygiene {
            check_sql_hygiene(
                val,
                self.rel_path,
                line,
                self.is_infra_db,
                self.is_pg_hygiene,
                self.errors,
            );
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
        if self.is_pure {
            if PURE_CRATES.contains(&first) {
                self.errors.push(format!(
                    "SK-AR-02: {}:{} pure file uses `{first}`",
                    self.rel_path.display(),
                    line
                ));
            }
            if first == "std" && matches!(second, "fs" | "net" | "env") {
                self.errors.push(format!(
                    "SK-AR-02: {}:{} pure file uses `std::{second}`",
                    self.rel_path.display(),
                    line
                ));
            }
            if self.is_core && first == "ring" && second == "rand" {
                self.errors.push(format!(
                    "SK-AR-02: {}:{} core file uses `ring::rand`",
                    self.rel_path.display(),
                    line
                ));
            }
        }
        if self.is_core && CORE_FORBIDDEN.contains(&first) {
            self.errors.push(format!(
                "Core-Isolation: {}:{} uses `{}`",
                self.rel_path.display(),
                line,
                segs.join("::")
            ));
        }
        if self.is_infra_db && DB_FORBIDDEN.contains(&first) {
            self.errors.push(format!(
                "DB-Isolation: {}:{} uses `{}`",
                self.rel_path.display(),
                line,
                segs.join("::")
            ));
        }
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
    for &term in NEUTRALITY_TERMS {
        if lower.contains(term) {
            errors.push(format!(
                "SK-AR-07: {}:{} ({kind}) contains `{term}`",
                rel.display(),
                line
            ));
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
                "SK-AR-07: {}:{} ({kind}) contains word `sport`",
                rel.display(),
                line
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
    enforce_infra_table_allowlist: bool,
    is_pg: bool,
    errors: &mut Vec<String>,
) {
    let toks: Vec<&str> = sql.split_whitespace().collect();
    for i in 0..toks.len() {
        let kw = toks.get(i).copied().unwrap_or("").to_ascii_uppercase();
        if kw == "CREATE"
            && toks
                .get(i + 1)
                .is_some_and(|t| t.eq_ignore_ascii_case("TABLE"))
        {
            let idx = if toks
                .get(i + 2)
                .is_some_and(|t| t.eq_ignore_ascii_case("IF"))
            {
                i + 5
            } else {
                i + 2
            };
            if let Some(raw) = toks.get(idx) {
                let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ';' | '"' | '`' | ','));
                let bare = cleaned
                    .rsplit('.')
                    .next()
                    .unwrap_or(cleaned)
                    .trim_matches('"');
                if enforce_infra_table_allowlist
                    && !bare.is_empty()
                    && !bare.starts_with('{')
                    && !INFRA_TABLES.contains(&bare)
                {
                    errors.push(format!(
                        "R5: {}:{} infra DB creates `{cleaned}`",
                        rel.display(),
                        line
                    ));
                }
                if is_pg && !cleaned.contains('.') && !cleaned.starts_with('{') {
                    errors.push(format!(
                        "PG-Hygiene: {}:{} bare CREATE TABLE `{cleaned}`",
                        rel.display(),
                        line
                    ));
                }
            }
        } else if is_pg {
            let target = match kw.as_str() {
                "INSERT"
                    if toks
                        .get(i + 1)
                        .is_some_and(|t| t.eq_ignore_ascii_case("INTO")) =>
                {
                    toks.get(i + 2).copied()
                }
                "DELETE"
                    if toks
                        .get(i + 1)
                        .is_some_and(|t| t.eq_ignore_ascii_case("FROM")) =>
                {
                    toks.get(i + 2).copied()
                }
                "UPDATE"
                    if i == 0
                        || !toks.get(i - 1).is_some_and(|t| {
                            t.eq_ignore_ascii_case("FOR")
                                || t.eq_ignore_ascii_case("ON")
                                || t.eq_ignore_ascii_case("DO")
                        }) =>
                {
                    toks.get(i + 1).copied()
                }
                _ => None,
            };
            if let Some(raw) = target {
                let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ';' | ','));
                if !cleaned.is_empty()
                    && !cleaned.contains('.')
                    && !cleaned.starts_with('{')
                    && cleaned
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'"'))
                {
                    errors.push(format!(
                        "PG-Hygiene: {}:{} bare `{kw}` target `{cleaned}`",
                        rel.display(),
                        line
                    ));
                }
            }
        }
    }
}
