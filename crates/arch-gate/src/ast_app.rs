//! Dual-class `*Config`/`*Policy` enforcement, public signature redlines, required trait
//! implementations, forbidden type definitions, and downstream application thin-shell rules
//! (`forbid_axum_middleware_from_fn`, `forbid_unmanaged_tokio_spawn`, `forbid_custom_error_enums`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use quote::ToTokens as _;
use syn::{Attribute, Item, Path as SynPath, Type};

use crate::ast_layout::has_cfg_test_attr;

/// Dual-class `*Config` / `*Policy` encapsulation audit configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DualClassConfig {
    /// Enforce 100% private fields on `pub struct *Policy` and 100% `pub` fields +
    /// `#[non_exhaustive]` + `impl Default` + no `pub fn with_*` on `pub struct *Config`.
    pub enabled: bool,
    /// Optional trait name required on all `pub struct *Config` and `pub enum *Config`
    /// (for example `Some("ValidateConfig".to_owned())`).
    pub required_validate_trait: Option<String>,
    /// Packages exempt from dual-class `*Config`/`*Policy` checks.
    pub exempt_packages: Vec<String>,
}

impl Default for DualClassConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required_validate_trait: None,
            exempt_packages: Vec::new(),
        }
    }
}

/// Scope for forbidding `axum::middleware::{from_fn, from_fn_with_state}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MiddlewareFromFnScope {
    /// Do not enforce `No-Middleware-FromFn`.
    #[default]
    Disabled,
    /// Enforce across all audited workspace packages.
    All,
    /// Enforce only for the listed workspace package names.
    Packages(Vec<String>),
}

impl MiddlewareFromFnScope {
    /// Return `true` when `pkg_name` is covered by this scope.
    #[must_use]
    pub fn applies_to(&self, pkg_name: &str) -> bool {
        match self {
            Self::Disabled => false,
            Self::All => true,
            Self::Packages(pkgs) => pkgs.iter().any(|p| p == pkg_name),
        }
    }
}

/// Optional rule forbidding raw `tokio::spawn` / `tokio::task::spawn` outside explicit bootstrap
/// or wiring modules (encouraging `RuntimeScope` / `TaskSupervisor`).
#[derive(Debug, Clone, Default)]
pub struct UnmanagedSpawnRule {
    /// Enable the unmanaged `tokio::spawn` gate.
    pub enabled: bool,
    /// Target package names (empty means all audited packages).
    pub packages: Vec<String>,
    /// Relative paths (matching either workspace-relative `rel_root` or `src/`-relative `rel_src`,
    /// exact or directory prefix) allowed to call `tokio::spawn` directly.
    pub allowed_paths: Vec<String>,
    /// Also forbid raw `tokio::spawn_blocking` / `tokio::task::spawn_blocking`.
    pub forbid_spawn_blocking: bool,
}

impl UnmanagedSpawnRule {
    /// Return `true` when raw `tokio::spawn` is forbidden in `(pkg_name, rel_root, rel_src)`.
    #[must_use]
    pub fn forbids_file(&self, pkg_name: &str, rel_root: &Path, rel_src: &Path) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.packages.is_empty() && !self.packages.iter().any(|p| p == pkg_name) {
            return false;
        }
        !matches_any_path_prefix(rel_root, rel_src, &self.allowed_paths)
    }
}

/// Optional rule forbidding ad-hoc `*Error` enum definitions inside target application directories
/// (encouraging unified `ApplicationError` / `ApiError` propagation).
#[derive(Debug, Clone)]
pub struct CustomErrorEnumRule {
    /// Target package names (empty means all audited packages).
    pub packages: Vec<String>,
    /// Relative directory or file path prefixes (matching either `rel_root` or `rel_src`; empty
    /// matches every file in matching packages).
    pub path_prefixes: Vec<String>,
    /// Forbidden enum name suffixes (default `["Error"]`).
    pub forbidden_suffixes: Vec<String>,
    /// When `true`, only `pub enum` definitions are rejected; when `false`, all visibilities are checked.
    pub only_public: bool,
    /// Specific enum names explicitly exempted from this rule.
    pub allowed_names: Vec<String>,
}

impl CustomErrorEnumRule {
    /// Create a rule forbidding `*Error` enums under `path_prefixes` (for example `["apps/server/src/modules"]`).
    #[must_use]
    pub fn for_paths(packages: &[&str], path_prefixes: &[&str]) -> Self {
        Self {
            packages: packages.iter().map(|s| (*s).to_owned()).collect(),
            path_prefixes: path_prefixes.iter().map(|s| (*s).to_owned()).collect(),
            forbidden_suffixes: vec!["Error".to_owned()],
            only_public: false,
            allowed_names: Vec::new(),
        }
    }

    /// Return `true` when this rule applies to `(pkg_name, rel_root, rel_src)`.
    #[must_use]
    pub fn applies_to_file(&self, pkg_name: &str, rel_root: &Path, rel_src: &Path) -> bool {
        if !self.packages.is_empty() && !self.packages.iter().any(|p| p == pkg_name) {
            return false;
        }
        if self.path_prefixes.is_empty() {
            return true;
        }
        matches_any_path_prefix(rel_root, rel_src, &self.path_prefixes)
    }
}

/// Package/module-scoped forbidden struct/enum definition rule (for example `DB-No-Erasure`).
#[derive(Debug, Clone, Default)]
pub struct ForbiddenTypeDefRule {
    /// Target package name.
    pub package: String,
    /// Optional top-level module filter.
    pub top_mod: Option<String>,
    /// Diagnostic tag prefix.
    pub tag: String,
    /// When `true`, only `pub` structs/enums trigger this rule.
    pub only_public: bool,
    /// Exact struct names forbidden in matching modules.
    pub forbidden_struct_names: Vec<String>,
    /// Enum name prefixes forbidden in matching modules.
    pub forbidden_enum_prefixes: Vec<String>,
}

impl ForbiddenTypeDefRule {
    fn matches(&self, pkg_name: &str, top_mod: &str) -> bool {
        self.package == pkg_name
            && self
                .top_mod
                .as_deref()
                .is_none_or(|expected| expected == top_mod)
    }
}

/// Crate-wide required trait implementation contract (for example `L1-Domain-Error`).
#[derive(Debug, Clone)]
pub struct RequiredTraitImplRule {
    /// Target package name.
    pub package: String,
    /// Target type name inside `package`.
    pub type_name: String,
    /// Diagnostic tag prefix.
    pub tag: String,
    /// Trait names that `type_name` must implement (for example `["SafeDiagnosticError"]`).
    pub required_traits: Vec<String>,
    /// Target types `T` for which `impl From<type_name> for T` must exist (for example `["ApplicationError"]`).
    pub required_from_into: Vec<String>,
}

/// Crate-wide index of implemented traits and `From<Src> for Dst` conversions.
#[derive(Debug, Default)]
pub struct TraitImplIndex {
    trait_impls: BTreeMap<String, BTreeSet<String>>,
    from_impls: BTreeMap<String, BTreeSet<String>>,
}

impl TraitImplIndex {
    /// Collect `#[derive(Default)]`, `impl Trait for Type`, and `impl From<Src> for Dst` items
    /// from a parsed non-test file.
    pub fn collect_file(&mut self, parsed: &syn::File) {
        for item in &parsed.items {
            if has_cfg_test_attr(item) {
                continue;
            }
            match item {
                Item::Struct(s) => {
                    if has_derive_default(&s.attrs) {
                        self.trait_impls
                            .entry("Default".to_owned())
                            .or_default()
                            .insert(s.ident.to_string());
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
                        if trait_name == "From" {
                            if let syn::PathArguments::AngleBracketed(ab) = &trait_seg.arguments
                                && let Some(syn::GenericArgument::Type(Type::Path(src_tp))) =
                                    ab.args.first()
                                && let Some(src_seg) = src_tp.path.segments.last()
                            {
                                self.from_impls
                                    .entry(self_name)
                                    .or_default()
                                    .insert(src_seg.ident.to_string());
                            }
                        } else {
                            self.trait_impls
                                .entry(trait_name)
                                .or_default()
                                .insert(self_name);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Return `true` when `type_name` implements `trait_name` in this crate.
    #[must_use]
    pub fn implements_trait(&self, trait_name: &str, type_name: &str) -> bool {
        self.trait_impls
            .get(trait_name)
            .is_some_and(|set| set.contains(type_name))
    }

    /// Return `true` when `impl From<src_type> for target_type` exists in this crate.
    #[must_use]
    pub fn implements_from(&self, src_type: &str, target_type: &str) -> bool {
        self.from_impls
            .get(target_type)
            .is_some_and(|set| set.contains(src_type))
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

/// Return `true` if `attrs` includes `#[non_exhaustive]`.
#[must_use]
pub fn has_non_exhaustive(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("non_exhaustive"))
}

/// Audit a public function/method signature for `*_for_tests` backdoors and bare `Result<_, String/&str>`.
pub fn audit_public_sig(
    sig: &syn::Signature,
    owner: Option<&str>,
    rel_path: &Path,
    forbid_test_backdoors: bool,
    forbid_result_string: bool,
    errors: &mut Vec<String>,
) {
    let fn_name = sig.ident.to_string();
    let line = sig.ident.span().start().line;
    let label = match owner {
        Some(ty) => format!("`{ty}::{fn_name}`"),
        None => format!("`{fn_name}`"),
    };
    if forbid_test_backdoors && fn_name.ends_with("_for_tests") {
        errors.push(format!(
            "No-Test-Backdoor: {}:{} public test backdoor {label} is forbidden",
            rel_path.display(),
            line
        ));
    }
    if !forbid_result_string {
        return;
    }
    if let syn::ReturnType::Type(_, ret_ty) = &sig.output {
        audit_public_type_for_result_string(ret_ty, rel_path, line, &label, errors);
    }
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = input {
            audit_public_type_for_result_string(&pat_ty.ty, rel_path, line, &label, errors);
        }
    }
    for param in &sig.generics.params {
        if let syn::GenericParam::Type(tp) = param {
            for bound in &tp.bounds {
                audit_type_param_bound_for_result_string(bound, rel_path, line, &label, errors);
            }
        }
    }
    if let Some(where_clause) = &sig.generics.where_clause {
        for pred in &where_clause.predicates {
            if let syn::WherePredicate::Type(pt) = pred {
                for bound in &pt.bounds {
                    audit_type_param_bound_for_result_string(bound, rel_path, line, &label, errors);
                }
            }
        }
    }
}

fn audit_type_param_bound_for_result_string(
    bound: &syn::TypeParamBound,
    rel_path: &Path,
    line: usize,
    label: &str,
    errors: &mut Vec<String>,
) {
    if let syn::TypeParamBound::Trait(tb) = bound {
        audit_path_for_result_string(&tb.path, rel_path, line, label, errors);
    }
}

/// Recursively inspect a public type for bare `Result<_, String>` or `Result<_, &str>`.
pub fn audit_public_type_for_result_string(
    ty: &Type,
    rel_path: &Path,
    line: usize,
    label: &str,
    errors: &mut Vec<String>,
) {
    match ty {
        Type::Path(tp) => audit_path_for_result_string(&tp.path, rel_path, line, label, errors),
        Type::Reference(tr) => {
            audit_public_type_for_result_string(&tr.elem, rel_path, line, label, errors);
        }
        Type::Tuple(tt) => {
            for elem in &tt.elems {
                audit_public_type_for_result_string(elem, rel_path, line, label, errors);
            }
        }
        Type::Slice(ts) => {
            audit_public_type_for_result_string(&ts.elem, rel_path, line, label, errors);
        }
        Type::Array(ta) => {
            audit_public_type_for_result_string(&ta.elem, rel_path, line, label, errors);
        }
        Type::Group(tg) => {
            audit_public_type_for_result_string(&tg.elem, rel_path, line, label, errors);
        }
        Type::Paren(tp) => {
            audit_public_type_for_result_string(&tp.elem, rel_path, line, label, errors);
        }
        Type::ImplTrait(it) => {
            for bound in &it.bounds {
                audit_type_param_bound_for_result_string(bound, rel_path, line, label, errors);
            }
        }
        Type::TraitObject(to) => {
            for bound in &to.bounds {
                audit_type_param_bound_for_result_string(bound, rel_path, line, label, errors);
            }
        }
        Type::BareFn(bf) => {
            if let syn::ReturnType::Type(_, ret_ty) = &bf.output {
                audit_public_type_for_result_string(ret_ty, rel_path, line, label, errors);
            }
        }
        _ => {}
    }
}

fn audit_path_for_result_string(
    path: &SynPath,
    rel_path: &Path,
    line: usize,
    label: &str,
    errors: &mut Vec<String>,
) {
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
                        errors.push(format!(
                            "No-Result-String: {}:{} public API {label} exposes bare string error `Result<_, String/&str>`",
                            rel_path.display(),
                            line
                        ));
                    }
                }
                for arg in &ab.args {
                    match arg {
                        syn::GenericArgument::Type(t) => {
                            audit_public_type_for_result_string(t, rel_path, line, label, errors);
                        }
                        syn::GenericArgument::AssocType(at) => {
                            audit_public_type_for_result_string(
                                &at.ty, rel_path, line, label, errors,
                            );
                        }
                        _ => {}
                    }
                }
            }
            syn::PathArguments::Parenthesized(pa) => {
                if let syn::ReturnType::Type(_, ret_ty) = &pa.output {
                    audit_public_type_for_result_string(ret_ty, rel_path, line, label, errors);
                }
            }
            syn::PathArguments::None => {}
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

/// Check a path for `axum::middleware::{from_fn, from_fn_with_state}` usage.
pub fn check_middleware_from_fn(
    pkg_name: &str,
    segs: &[String],
    rel_path: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    let is_from_fn = segs
        .last()
        .is_some_and(|s| matches!(s.as_str(), "from_fn" | "from_fn_with_state"))
        && (segs.len() == 1
            || segs
                .iter()
                .any(|s| matches!(s.as_str(), "middleware" | "axum")));
    if is_from_fn {
        errors.push(format!(
            "No-Middleware-FromFn: {}:{} `{pkg_name}` production code must not use `{}` (use zero-Box::pin Tower Layer/Service)",
            rel_path.display(),
            line,
            segs.join("::")
        ));
    }
}

/// Check a path for unmanaged `tokio::spawn` / `tokio::task::spawn` (and optional `spawn_blocking`).
pub fn check_unmanaged_spawn(
    segs: &[String],
    imported_tokio_task: bool,
    forbid_spawn_blocking: bool,
    rel_path: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    let strs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let is_spawn = matches!(
        strs.as_slice(),
        ["tokio", "spawn", ..] | ["tokio", "task", "spawn", ..]
    ) || (imported_tokio_task && matches!(strs.as_slice(), ["task", "spawn", ..]));
    let is_spawn_blocking = forbid_spawn_blocking
        && (matches!(
            strs.as_slice(),
            ["tokio", "spawn_blocking", ..] | ["tokio", "task", "spawn_blocking", ..]
        ) || (imported_tokio_task
            && matches!(strs.as_slice(), ["task", "spawn_blocking", ..])));

    if is_spawn || is_spawn_blocking {
        errors.push(format!(
            "No-Unmanaged-Spawn: {}:{} raw `{}` is forbidden outside allowlisted bootstrap modules (use RuntimeScope / TaskSupervisor)",
            rel_path.display(),
            line,
            segs.join("::")
        ));
    }
}

/// Check an enum definition against configured [`CustomErrorEnumRule`]s.
pub fn check_custom_error_enums(
    pkg_name: &str,
    rel_root: &Path,
    rel_src: &Path,
    item: &syn::ItemEnum,
    rules: &[CustomErrorEnumRule],
    errors: &mut Vec<String>,
) {
    let name = item.ident.to_string();
    let is_pub = matches!(item.vis, syn::Visibility::Public(_));
    let line = item.ident.span().start().line;
    for rule in rules {
        if !rule.applies_to_file(pkg_name, rel_root, rel_src) {
            continue;
        }
        if rule.only_public && !is_pub {
            continue;
        }
        if rule.allowed_names.iter().any(|allowed| allowed == &name) {
            continue;
        }
        if rule
            .forbidden_suffixes
            .iter()
            .any(|suffix| !suffix.is_empty() && name.ends_with(suffix))
        {
            errors.push(format!(
                "No-Custom-Error-Enum: {}:{} custom error enum `{name}` is forbidden (propagate unified ApplicationError / ApiError)",
                rel_root.display(),
                line
            ));
            break;
        }
    }
}

/// Check a struct definition against configured [`ForbiddenTypeDefRule`]s.
pub fn check_forbidden_struct_defs(
    pkg_name: &str,
    top_mod: &str,
    rel_root: &Path,
    item: &syn::ItemStruct,
    rules: &[ForbiddenTypeDefRule],
    errors: &mut Vec<String>,
) {
    let name = item.ident.to_string();
    let is_pub = matches!(item.vis, syn::Visibility::Public(_));
    let line = item.ident.span().start().line;
    for rule in rules {
        if !rule.matches(pkg_name, top_mod) || (rule.only_public && !is_pub) {
            continue;
        }
        if rule.forbidden_struct_names.iter().any(|s| s == &name) {
            errors.push(format!(
                "{}: {}:{} `{top_mod}` must not define forbidden struct `{name}`",
                rule.tag,
                rel_root.display(),
                line
            ));
        }
    }
}

/// Check an enum definition against configured [`ForbiddenTypeDefRule`]s.
pub fn check_forbidden_enum_defs(
    pkg_name: &str,
    top_mod: &str,
    rel_root: &Path,
    item: &syn::ItemEnum,
    rules: &[ForbiddenTypeDefRule],
    errors: &mut Vec<String>,
) {
    let name = item.ident.to_string();
    let is_pub = matches!(item.vis, syn::Visibility::Public(_));
    let line = item.ident.span().start().line;
    for rule in rules {
        if !rule.matches(pkg_name, top_mod) || (rule.only_public && !is_pub) {
            continue;
        }
        if rule
            .forbidden_enum_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && name.starts_with(prefix))
        {
            errors.push(format!(
                "{}: {}:{} `{top_mod}` must not define forbidden enum `{name}`",
                rule.tag,
                rel_root.display(),
                line
            ));
        }
    }
}

fn matches_any_path_prefix(rel_root: &Path, rel_src: &Path, prefixes: &[String]) -> bool {
    let root_norm = normalize_path(rel_root);
    let src_norm = normalize_path(rel_src);
    prefixes.iter().any(|raw| {
        let prefix = raw.replace('\\', "/");
        let prefix = prefix.trim_end_matches('/');
        if prefix.is_empty() {
            return false;
        }
        path_matches_prefix(&root_norm, prefix) || path_matches_prefix(&src_norm, prefix)
    })
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
