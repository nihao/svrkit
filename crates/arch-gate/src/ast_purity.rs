//! Purity boundary, crate/module symbol isolation, intra-crate module direction DAG,
//! and product-neutrality AST rules.

use std::path::Path;

use syn::{Attribute, Expr, ExprLit, Lit, Meta};

use crate::ast_layout::resolve_internal_top_mod;

/// Configuration for pure-module enforcement (`pure = true` / `pure_default = true` / `pure_modules`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PurityConfig {
    /// Enable purity checks on modules classified as pure by package metadata.
    pub enabled: bool,
    /// Diagnostic tag prefix (for example `"Purity"` or `"SK-AR-02"`).
    pub tag: String,
    /// External crate root path segments forbidden inside pure files.
    pub forbidden_crates: Vec<String>,
    /// Identifiers (such as implicit wall-clock types) forbidden inside pure files.
    pub forbidden_idents: Vec<String>,
    /// `std::<module>` submodules forbidden inside pure files (for example `fs`, `net`, `env`).
    pub forbidden_std_modules: Vec<String>,
    /// Extra per-package two-segment forbidden paths inside pure files:
    /// `(package_name, first_segment, second_segment)` (for example `("svrkit-core", "ring", "rand")`).
    pub package_forbidden_two_seg_paths: Vec<(String, String, String)>,
}

impl Default for PurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tag: "Purity".to_owned(),
            forbidden_crates: vec![
                "tokio".to_owned(),
                "hyper".to_owned(),
                "reqwest".to_owned(),
                "sqlx".to_owned(),
                "getrandom".to_owned(),
                "rand".to_owned(),
            ],
            forbidden_idents: vec!["SystemTime".to_owned(), "Instant".to_owned()],
            forbidden_std_modules: vec!["fs".to_owned(), "net".to_owned(), "env".to_owned()],
            package_forbidden_two_seg_paths: Vec::new(),
        }
    }
}

/// Package- or module-scoped symbol/path isolation rule (for example `Core-Isolation`,
/// `DB-Isolation`, `DB-No-Erasure`, or external framework isolation in a layer module).
#[derive(Debug, Clone, Default)]
pub struct IsolationRule {
    /// Target workspace package name.
    pub package: String,
    /// Optional top-level module name restriction (`None` applies to the entire package).
    pub top_mod: Option<String>,
    /// Diagnostic tag prefix.
    pub tag: String,
    /// Identifiers forbidden in matching files.
    pub forbidden_idents: Vec<String>,
    /// Leading path segments forbidden in matching files.
    pub forbidden_first_segments: Vec<String>,
    /// Two-segment `(first, second)` paths forbidden in matching files.
    pub forbidden_two_seg_paths: Vec<(String, String)>,
}

/// Intra-crate top-level module dependency direction rule (for example `svrkit-web` 6-layer DAG
/// or `svrkit-db` `shared`/`pg`/`sqlite` isolation).
#[derive(Debug, Clone)]
pub struct ModuleDirectionRule {
    /// Target workspace package name (its Rust crate identifier is derived via `-` -> `_`).
    pub package: String,
    /// Source top-level module name (for example `"protocol"`, `"layer"`, `"shared"`).
    pub from_top_mod: String,
    /// Target top-level module names that `from_top_mod` must not reference.
    pub forbidden_target_top_mods: Vec<String>,
}

impl ModuleDirectionRule {
    /// Create an intra-crate directional dependency restriction.
    #[must_use]
    pub fn new(
        package: impl Into<String>,
        from_top_mod: impl Into<String>,
        forbidden_target_top_mods: &[&str],
    ) -> Self {
        Self {
            package: package.into(),
            from_top_mod: from_top_mod.into(),
            forbidden_target_top_mods: forbidden_target_top_mods
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// Product/domain neutrality vocabulary audit (scans identifiers, string literals, and doc comments).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NeutralityConfig {
    /// Diagnostic tag prefix (for example `"Neutrality"` or `"SK-AR-07"`).
    pub tag: String,
    /// Case-insensitive substrings forbidden anywhere in identifiers, literals, and docs.
    pub forbidden_substrings: Vec<String>,
    /// Case-insensitive whole words (alphanumeric boundary) forbidden in identifiers, literals, and docs.
    pub forbidden_words: Vec<String>,
}

impl Default for NeutralityConfig {
    fn default() -> Self {
        Self {
            tag: "Neutrality".to_owned(),
            forbidden_substrings: Vec::new(),
            forbidden_words: Vec::new(),
        }
    }
}

impl NeutralityConfig {
    /// Return `true` when at least one forbidden substring or word is configured.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.forbidden_substrings.is_empty() || !self.forbidden_words.is_empty()
    }
}

/// Check a `#[doc = "..."]` attribute against `neutrality`.
pub fn check_doc_attr(
    attr: &Attribute,
    rel_path: &Path,
    neutrality: &NeutralityConfig,
    errors: &mut Vec<String>,
) {
    if !neutrality.is_active() {
        return;
    }
    if attr.path().is_ident("doc")
        && let Meta::NameValue(nv) = &attr.meta
        && let Expr::Lit(ExprLit {
            lit: Lit::Str(lit), ..
        }) = &nv.value
    {
        check_neutrality(
            &lit.value(),
            rel_path,
            lit.span().start().line,
            "doc",
            neutrality,
            errors,
        );
    }
}

/// Check arbitrary text (identifier, literal, or doc comment) against `neutrality`.
pub fn check_neutrality(
    text: &str,
    rel_path: &Path,
    line: usize,
    kind: &str,
    neutrality: &NeutralityConfig,
    errors: &mut Vec<String>,
) {
    if !neutrality.is_active() {
        return;
    }
    let lower = text.to_ascii_lowercase();
    let loc = rel_path.display();
    let tag = neutrality.tag.as_str();
    for term in &neutrality.forbidden_substrings {
        let term_lower = term.to_ascii_lowercase();
        if !term_lower.is_empty() && lower.contains(&term_lower) {
            errors.push(format!("{tag}: {loc}:{line} ({kind}) contains `{term}`"));
        }
    }
    let bytes = lower.as_bytes();
    for word in &neutrality.forbidden_words {
        let word_lower = word.to_ascii_lowercase();
        if word_lower.is_empty() {
            continue;
        }
        let mut off = 0;
        while let Some(pos) = lower.get(off..).and_then(|s| s.find(&word_lower)) {
            let start = off + pos;
            let left_ok =
                start == 0 || !bytes.get(start - 1).is_some_and(u8::is_ascii_alphanumeric);
            let right_ok = !bytes
                .get(start + word_lower.len())
                .is_some_and(u8::is_ascii_alphanumeric);
            if left_ok && right_ok {
                errors.push(format!(
                    "{tag}: {loc}:{line} ({kind}) contains word `{word}`"
                ));
                break;
            }
            off = start + 1;
        }
    }
}

/// Check an identifier against purity rules.
pub fn check_purity_ident(
    ident: &str,
    rel_path: &Path,
    line: usize,
    config: &PurityConfig,
    errors: &mut Vec<String>,
) {
    if !config.enabled {
        return;
    }
    if config.forbidden_idents.iter().any(|f| f == ident) {
        errors.push(format!(
            "{}: {}:{} pure file uses `{ident}`",
            config.tag,
            rel_path.display(),
            line
        ));
    }
}

/// Check a path segment slice against purity rules.
pub fn check_purity_path(
    pkg_name: &str,
    segs: &[String],
    rel_path: &Path,
    line: usize,
    config: &PurityConfig,
    errors: &mut Vec<String>,
) {
    if !config.enabled {
        return;
    }
    let first = segs.first().map(String::as_str).unwrap_or("");
    let second = segs.get(1).map(String::as_str).unwrap_or("");
    let loc = rel_path.display();
    let tag = config.tag.as_str();

    if config.forbidden_crates.iter().any(|c| c == first) {
        errors.push(format!("{tag}: {loc}:{line} pure file uses `{first}`"));
    }
    if first == "std" && config.forbidden_std_modules.iter().any(|m| m == second) {
        errors.push(format!(
            "{tag}: {loc}:{line} pure file uses `std::{second}`"
        ));
    }
    for (rule_pkg, rule_first, rule_second) in &config.package_forbidden_two_seg_paths {
        if rule_pkg == pkg_name && first == rule_first && second == rule_second {
            errors.push(format!(
                "{tag}: {loc}:{line} pure file uses `{rule_first}::{rule_second}`"
            ));
        }
    }
}

/// Check an identifier against matching [`IsolationRule`]s.
pub fn check_isolation_ident(
    pkg_name: &str,
    top_mod: &str,
    ident: &str,
    rel_path: &Path,
    line: usize,
    rules: &[IsolationRule],
    errors: &mut Vec<String>,
) {
    for rule in rules {
        if !rule_matches(rule, pkg_name, top_mod) {
            continue;
        }
        if rule.forbidden_idents.iter().any(|f| f == ident) {
            errors.push(format!(
                "{}: {}:{} uses `{ident}`",
                rule.tag,
                rel_path.display(),
                line
            ));
        }
    }
}

/// Check a path segment slice against matching [`IsolationRule`]s.
pub fn check_isolation_path(
    pkg_name: &str,
    top_mod: &str,
    segs: &[String],
    rel_path: &Path,
    line: usize,
    rules: &[IsolationRule],
    errors: &mut Vec<String>,
) {
    let first = segs.first().map(String::as_str).unwrap_or("");
    let second = segs.get(1).map(String::as_str).unwrap_or("");
    for rule in rules {
        if !rule_matches(rule, pkg_name, top_mod) {
            continue;
        }
        if rule.forbidden_first_segments.iter().any(|f| f == first) {
            errors.push(format!(
                "{}: {}:{} uses `{}`",
                rule.tag,
                rel_path.display(),
                line,
                segs.join("::")
            ));
        }
        if rule
            .forbidden_two_seg_paths
            .iter()
            .any(|(f1, f2)| f1 == first && f2 == second)
        {
            errors.push(format!(
                "{}: {}:{} must not reference `{}`",
                rule.tag,
                rel_path.display(),
                line,
                segs.join("::")
            ));
        }
    }
}

/// Source file location context passed to intra-crate module direction checks.
pub(crate) struct ModulePathContext<'a> {
    pub pkg_name: &'a str,
    pub top_mod: &'a str,
    pub mod_depth: usize,
    pub rel_path: &'a Path,
}

/// Check an internal path reference against matching [`ModuleDirectionRule`]s.
pub(crate) fn check_module_direction(
    loc: &ModulePathContext<'_>,
    segs: &[String],
    line: usize,
    rules: &[ModuleDirectionRule],
    errors: &mut Vec<String>,
) {
    let crate_ident = loc.pkg_name.replace('-', "_");
    let Some(target_top) = resolve_internal_top_mod(segs, &crate_ident, loc.mod_depth) else {
        return;
    };
    for rule in rules {
        if rule.package == loc.pkg_name
            && rule.from_top_mod == loc.top_mod
            && rule
                .forbidden_target_top_mods
                .iter()
                .any(|t| t == target_top)
        {
            errors.push(format!(
                "Module-Direction: {}:{} `{}::{}` must not reference `{}`",
                loc.rel_path.display(),
                line,
                loc.pkg_name,
                loc.top_mod,
                segs.join("::")
            ));
        }
    }
}

fn rule_matches(rule: &IsolationRule, pkg_name: &str, top_mod: &str) -> bool {
    if rule.package != pkg_name {
        return false;
    }
    match &rule.top_mod {
        Some(expected) => expected == top_mod,
        None => true,
    }
}
