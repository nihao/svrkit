//! Unified `syn` AST workspace source auditor orchestrating layout, purity, isolation, SQL
//! hygiene, dual-class `*Config`/`*Policy`, and downstream application thin-shell rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, ExprLit, Item, Lit, Path as SynPath, Type};

use crate::ast_app::{
    CustomErrorEnumRule, DualClassConfig, ForbiddenTypeDefRule, MiddlewareFromFnScope,
    RequiredTraitImplRule, TraitImplIndex, UnmanagedSpawnRule, audit_public_sig,
    audit_public_type_for_result_string, check_custom_error_enums, check_forbidden_enum_defs,
    check_forbidden_struct_defs, check_middleware_from_fn, check_unmanaged_spawn,
    has_non_exhaustive,
};
use crate::ast_layout::{
    LineLimits, SingleImportPathConfig, check_duplicate_pub_consts, check_g2_thin_mod,
    check_g7_dual_layout, check_mod_no_dual_leaf_export, check_single_import_path,
    check_test_module_declarations, collect_sloc_lines, flatten_use_tree, has_cfg_test_attr,
    module_depth, top_module_name,
};
use crate::ast_purity::{
    IsolationRule, ModuleDirectionRule, ModulePathContext, NeutralityConfig, PurityConfig,
    check_doc_attr, check_isolation_ident, check_isolation_path, check_module_direction,
    check_neutrality, check_purity_ident, check_purity_path,
};
use crate::ast_sql::{SqlHygieneRule, check_sql_hygiene};
use crate::cargo::collect_files_with_ext;
use crate::error::{GateError, finish_violations};
use crate::metadata::{CargoMetadata, PackageRoleMetadata};

/// Top-level configuration for [`audit_workspace_sources`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AstAuditConfig {
    /// Table name under `[package.metadata.<metadata_namespace>]` (for example `"svrkit"`,
    /// `"bizkit"`, or `"sport"`).
    pub metadata_namespace: String,
    /// Roles skipped during AST auditing (default `["tooling"]`).
    pub skip_roles: Vec<String>,
    /// Specific package names skipped during AST auditing.
    pub skip_packages: Vec<String>,
    /// When `true`, packages without `[package.metadata.<namespace>]` are still audited using
    /// empty purity metadata (`pure = false`); when `false`, they are skipped.
    pub audit_packages_without_metadata: bool,
    /// Enforce G2 thin `mod.rs` (only `mod` declarations and `use`/`pub use`).
    pub check_g2_thin_mod: bool,
    /// Enforce G7 single module layout (forbid `<topic>.rs` + `<topic>/` coexistence).
    pub check_g7_dual_layout: bool,
    /// Enforce `#[cfg(test)]` on external `mod tests;` / `mod *_tests;` declarations.
    pub check_test_module_gate: bool,
    /// Forbid `tokio::task_local!` and `tokio::task_local` paths.
    pub forbid_task_local: bool,
    /// Forbid public `*_for_tests` functions and methods.
    pub forbid_test_backdoors: bool,
    /// Forbid `Result<_, String>` and `Result<_, &str>` in public APIs.
    pub forbid_public_result_string: bool,
    /// Default SLOC and physical line limits for non-test `.rs` files.
    pub default_line_limits: LineLimits,
    /// Optional per-package SLOC / physical line overrides (for example `500` SLOC for an app server).
    pub package_line_limits: BTreeMap<String, LineLimits>,
    /// Single-import-path and duplicate `pub const` rules.
    pub single_import_path: SingleImportPathConfig,
    /// Pure-module boundary rules.
    pub purity: PurityConfig,
    /// Dual-class `*Config` / `*Policy` rules.
    pub dual_class: DualClassConfig,
    /// Product/domain neutrality vocabulary check.
    pub neutrality: NeutralityConfig,
    /// Crate/module symbol and path isolation rules.
    pub isolation_rules: Vec<IsolationRule>,
    /// Intra-crate top-level module direction rules.
    pub module_direction_rules: Vec<ModuleDirectionRule>,
    /// SQL hygiene and infrastructure DDL allowlist rules.
    pub sql_hygiene_rules: Vec<SqlHygieneRule>,
    /// Forbidden struct/enum definition rules (for example `DB-No-Erasure`).
    pub forbidden_type_defs: Vec<ForbiddenTypeDefRule>,
    /// Required crate-wide trait and `From<T> for U` implementation contracts.
    pub required_trait_impls: Vec<RequiredTraitImplRule>,
    /// Scope for forbidding `axum::middleware::{from_fn, from_fn_with_state}`.
    pub forbid_axum_middleware_from_fn: MiddlewareFromFnScope,
    /// Optional rule forbidding raw `tokio::spawn` outside allowlisted bootstrap modules.
    pub forbid_unmanaged_tokio_spawn: UnmanagedSpawnRule,
    /// Optional rules forbidding custom `*Error` enums in target business modules.
    pub forbid_custom_error_enums: Vec<CustomErrorEnumRule>,
}

impl Default for AstAuditConfig {
    fn default() -> Self {
        Self {
            metadata_namespace: "svrkit".to_owned(),
            skip_roles: vec!["tooling".to_owned()],
            skip_packages: Vec::new(),
            audit_packages_without_metadata: false,
            check_g2_thin_mod: true,
            check_g7_dual_layout: true,
            check_test_module_gate: true,
            forbid_task_local: true,
            forbid_test_backdoors: true,
            forbid_public_result_string: true,
            default_line_limits: LineLimits::default(),
            package_line_limits: BTreeMap::new(),
            single_import_path: SingleImportPathConfig::default(),
            purity: PurityConfig::default(),
            dual_class: DualClassConfig::default(),
            neutrality: NeutralityConfig::default(),
            isolation_rules: Vec::new(),
            module_direction_rules: Vec::new(),
            sql_hygiene_rules: Vec::new(),
            forbidden_type_defs: Vec::new(),
            required_trait_impls: Vec::new(),
            forbid_axum_middleware_from_fn: MiddlewareFromFnScope::Disabled,
            forbid_unmanaged_tokio_spawn: UnmanagedSpawnRule::default(),
            forbid_custom_error_enums: Vec::new(),
        }
    }
}

/// Audit all non-skipped workspace member packages under `root` according to `config`.
pub fn audit_workspace_sources(
    root: &Path,
    metadata: &CargoMetadata,
    config: &AstAuditConfig,
) -> Result<(), GateError> {
    let mut errors = Vec::new();
    let ns = config.metadata_namespace.as_str();

    for pkg in metadata.workspace_packages() {
        if config.skip_packages.iter().any(|p| p == &pkg.name) {
            continue;
        }
        let Some(crate_dir) = pkg.manifest_path.parent() else {
            continue;
        };
        let meta = match pkg.role_metadata(ns)? {
            Some(m) => m,
            None if config.audit_packages_without_metadata => PackageRoleMetadata::default(),
            None => continue,
        };
        if meta
            .role
            .as_deref()
            .is_some_and(|role| config.skip_roles.iter().any(|s| s == role))
        {
            continue;
        }

        let src_dir = crate_dir.join("src");
        if config.check_g7_dual_layout {
            check_g7_dual_layout(root, &src_dir, &mut errors)?;
        }

        let mut rs_files = Vec::new();
        collect_files_with_ext(&src_dir, "rs", &mut rs_files)?;

        let mut parsed_files: Vec<(PathBuf, PathBuf, usize, syn::File)> = Vec::new();
        let mut trait_index = TraitImplIndex::default();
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
            let content = fs::read_to_string(&file).map_err(|err| GateError::io(&file, err))?;
            let physical_lines = content.lines().count();
            let parsed = syn::parse_file(&content)
                .map_err(|err| GateError::parse(rel_root.display().to_string(), err))?;
            trait_index.collect_file(&parsed);
            parsed_files.push((rel_src, rel_root, physical_lines, parsed));
        }

        let limits = config
            .package_line_limits
            .get(&pkg.name)
            .copied()
            .unwrap_or(config.default_line_limits);
        let single_path_active = !config
            .single_import_path
            .exempt_packages
            .iter()
            .any(|p| p == &pkg.name);
        let dual_class_active = config.dual_class.enabled
            && !config
                .dual_class
                .exempt_packages
                .iter()
                .any(|p| p == &pkg.name);

        for (rel_src, rel_root, physical_lines, parsed) in &parsed_files {
            audit_parsed_file(
                &FileAuditContext {
                    pkg_name: pkg.name.as_str(),
                    rel_src,
                    rel_root,
                    physical_lines: *physical_lines,
                    is_pure: meta.is_module_pure(rel_src),
                    single_path_active,
                    dual_class_active,
                    limits,
                    config,
                },
                parsed,
                &mut pub_consts,
                &mut pub_field_configs,
                &mut pub_enum_configs,
                &mut errors,
            );
        }

        if dual_class_active {
            verify_collected_configs(
                &pub_field_configs,
                &pub_enum_configs,
                &trait_index,
                &config.dual_class,
                &mut errors,
            );
        }

        for req in &config.required_trait_impls {
            if req.package != pkg.name {
                continue;
            }
            for trait_name in &req.required_traits {
                if !trait_index.implements_trait(trait_name, &req.type_name) {
                    errors.push(format!(
                        "{}: `{}::{}` must implement `{trait_name}`",
                        req.tag, req.package, req.type_name
                    ));
                }
            }
            for target_type in &req.required_from_into {
                if !trait_index.implements_from(&req.type_name, target_type) {
                    errors.push(format!(
                        "{}: `{}::{}` must implement `From<{}> for {target_type}`",
                        req.tag, req.package, req.type_name, req.type_name
                    ));
                }
            }
        }
    }

    finish_violations(errors)
}

/// Audit a single in-memory Rust source snippet using `config` (useful for downstream gate tests).
pub fn audit_source_snippet(
    pkg_name: &str,
    rel_src: &Path,
    rel_root: &Path,
    src: &str,
    is_pure: bool,
    config: &AstAuditConfig,
) -> Result<Vec<String>, GateError> {
    let parsed = syn::parse_file(src)
        .map_err(|err| GateError::parse(rel_root.display().to_string(), err))?;
    let mut trait_index = TraitImplIndex::default();
    trait_index.collect_file(&parsed);
    let mut pub_consts = BTreeMap::new();
    let mut pub_field_configs = Vec::new();
    let mut pub_enum_configs = Vec::new();
    let mut errors = Vec::new();

    let limits = config
        .package_line_limits
        .get(pkg_name)
        .copied()
        .unwrap_or(config.default_line_limits);
    let single_path_active = !config
        .single_import_path
        .exempt_packages
        .iter()
        .any(|p| p == pkg_name);
    let dual_class_active = config.dual_class.enabled
        && !config
            .dual_class
            .exempt_packages
            .iter()
            .any(|p| p == pkg_name);

    audit_parsed_file(
        &FileAuditContext {
            pkg_name,
            rel_src,
            rel_root,
            physical_lines: src.lines().count(),
            is_pure,
            single_path_active,
            dual_class_active,
            limits,
            config,
        },
        &parsed,
        &mut pub_consts,
        &mut pub_field_configs,
        &mut pub_enum_configs,
        &mut errors,
    );

    if dual_class_active {
        verify_collected_configs(
            &pub_field_configs,
            &pub_enum_configs,
            &trait_index,
            &config.dual_class,
            &mut errors,
        );
    }

    Ok(errors)
}

struct FileAuditContext<'a> {
    pkg_name: &'a str,
    rel_src: &'a Path,
    rel_root: &'a Path,
    physical_lines: usize,
    is_pure: bool,
    single_path_active: bool,
    dual_class_active: bool,
    limits: LineLimits,
    config: &'a AstAuditConfig,
}

fn audit_parsed_file(
    ctx: &FileAuditContext<'_>,
    parsed: &syn::File,
    pub_consts: &mut BTreeMap<(String, String, String), (PathBuf, usize)>,
    pub_field_configs: &mut Vec<(String, PathBuf, usize, bool)>,
    pub_enum_configs: &mut Vec<(String, PathBuf, usize)>,
    errors: &mut Vec<String>,
) {
    let config = ctx.config;
    for attr in &parsed.attrs {
        check_doc_attr(attr, ctx.rel_root, &config.neutrality, errors);
    }

    if ctx.rel_src.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
        if config.check_g2_thin_mod {
            check_g2_thin_mod(ctx.rel_root, parsed, errors);
        }
        if ctx.single_path_active && config.single_import_path.check_mod_dual_leaf_export {
            check_mod_no_dual_leaf_export(ctx.rel_root, parsed, errors);
        }
    }
    if ctx.single_path_active && ctx.rel_src == Path::new("lib.rs") {
        check_single_import_path(
            ctx.pkg_name,
            ctx.rel_root,
            parsed,
            &config.single_import_path,
            errors,
        );
    }
    if config.check_test_module_gate {
        check_test_module_declarations(ctx.rel_root, parsed, errors);
    }

    let top_mod = top_module_name(ctx.rel_src);
    let mod_depth = module_depth(ctx.rel_src);
    if ctx.single_path_active && config.single_import_path.check_duplicate_pub_consts {
        let const_bucket = config
            .single_import_path
            .const_bucket_top_mods
            .get(ctx.pkg_name)
            .filter(|mods| mods.iter().any(|m| m == top_mod))
            .map_or("", |_| top_mod);
        check_duplicate_pub_consts(ctx.rel_root, parsed, const_bucket, pub_consts, errors);
    }

    let mut sloc = BTreeSet::new();
    let mut visitor = FileAuditor {
        pkg_name: ctx.pkg_name,
        top_mod,
        mod_depth,
        rel_src: ctx.rel_src,
        rel_root: ctx.rel_root,
        is_pure: ctx.is_pure,
        single_path_active: ctx.single_path_active,
        dual_class_active: ctx.dual_class_active,
        forbid_from_fn: config
            .forbid_axum_middleware_from_fn
            .applies_to(ctx.pkg_name),
        forbid_unmanaged_spawn: config.forbid_unmanaged_tokio_spawn.forbids_file(
            ctx.pkg_name,
            ctx.rel_root,
            ctx.rel_src,
        ),
        imported_tokio_task: false,
        config,
        pub_field_configs,
        pub_enum_configs,
        errors,
    };
    for item in &parsed.items {
        if has_cfg_test_attr(item) {
            continue;
        }
        if ctx.limits.max_prod_sloc.is_some() {
            collect_sloc_lines(item, &mut sloc);
        }
        visitor.visit_item(item);
    }

    if let Some(max_sloc) = ctx.limits.max_prod_sloc
        && sloc.len() > max_sloc
    {
        errors.push(format!(
            "SLOC: {} has {} lines (max {max_sloc})",
            ctx.rel_root.display(),
            sloc.len()
        ));
    }
    if let Some(max_lines) = ctx.limits.max_physical_lines
        && ctx.physical_lines > max_lines
    {
        errors.push(format!(
            "File-Lines: {} has {} physical lines (max {max_lines}; split inline tests into `<name>_tests.rs`)",
            ctx.rel_root.display(),
            ctx.physical_lines
        ));
    }
}

fn verify_collected_configs(
    pub_field_configs: &[(String, PathBuf, usize, bool)],
    pub_enum_configs: &[(String, PathBuf, usize)],
    trait_index: &TraitImplIndex,
    dual_class: &DualClassConfig,
    errors: &mut Vec<String>,
) {
    for (name, rel_root, line, has_non_exhaustive_attr) in pub_field_configs {
        if !has_non_exhaustive_attr {
            errors.push(format!(
                "Config-DualClass: {}:{} `{name}` must have `#[non_exhaustive]`",
                rel_root.display(),
                line
            ));
        }
        if !trait_index.implements_trait("Default", name) {
            errors.push(format!(
                "Config-DualClass: {}:{} `{name}` must implement `Default`",
                rel_root.display(),
                line
            ));
        }
        if let Some(validate_trait) = &dual_class.required_validate_trait
            && !trait_index.implements_trait(validate_trait, name)
        {
            errors.push(format!(
                "Config-Validate: {}:{} `{name}` must implement `{validate_trait}`",
                rel_root.display(),
                line
            ));
        }
    }
    if let Some(validate_trait) = &dual_class.required_validate_trait {
        for (name, rel_root, line) in pub_enum_configs {
            if !trait_index.implements_trait(validate_trait, name) {
                errors.push(format!(
                    "Config-Validate: {}:{} `{name}` must implement `{validate_trait}`",
                    rel_root.display(),
                    line
                ));
            }
        }
    }
}

struct FileAuditor<'a> {
    pkg_name: &'a str,
    top_mod: &'a str,
    mod_depth: usize,
    rel_src: &'a Path,
    rel_root: &'a Path,
    is_pure: bool,
    single_path_active: bool,
    dual_class_active: bool,
    forbid_from_fn: bool,
    forbid_unmanaged_spawn: bool,
    imported_tokio_task: bool,
    config: &'a AstAuditConfig,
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
            check_doc_attr(attr, self.rel_root, &self.config.neutrality, self.errors);
            return;
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident.to_string();
        let line = ident.span().start().line;
        check_neutrality(
            &name,
            self.rel_root,
            line,
            "ident",
            &self.config.neutrality,
            self.errors,
        );
        if self.is_pure {
            check_purity_ident(&name, self.rel_root, line, &self.config.purity, self.errors);
        }
        check_isolation_ident(
            self.pkg_name,
            self.top_mod,
            &name,
            self.rel_root,
            line,
            &self.config.isolation_rules,
            self.errors,
        );
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        check_forbidden_struct_defs(
            self.pkg_name,
            self.top_mod,
            self.rel_root,
            item,
            &self.config.forbidden_type_defs,
            self.errors,
        );
        if self.dual_class_active
            && matches!(item.vis, syn::Visibility::Public(_))
            && let syn::Fields::Named(fields) = &item.fields
        {
            let name = item.ident.to_string();
            let line = item.ident.span().start().line;
            if name.ends_with("Policy") {
                for id in fields
                    .named
                    .iter()
                    .filter(|f| matches!(f.vis, syn::Visibility::Public(_)))
                    .filter_map(|f| f.ident.as_ref())
                {
                    self.errors.push(format!(
                        "Private-Fields: {}:{} `{name}.{id}` is pub",
                        self.rel_root.display(),
                        id.span().start().line
                    ));
                }
            } else if name.ends_with("Config") {
                for id in fields
                    .named
                    .iter()
                    .filter(|f| !matches!(f.vis, syn::Visibility::Public(_)))
                    .filter_map(|f| f.ident.as_ref())
                {
                    self.errors.push(format!(
                        "Config-DualClass: {}:{} `{name}.{id}` is private (use `pub` fields on `*Config` or rename invariant value objects to `*Policy`)",
                        self.rel_root.display(),
                        id.span().start().line
                    ));
                }
                self.pub_field_configs.push((
                    name,
                    self.rel_root.to_path_buf(),
                    line,
                    has_non_exhaustive(&item.attrs),
                ));
            }
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        check_forbidden_enum_defs(
            self.pkg_name,
            self.top_mod,
            self.rel_root,
            item,
            &self.config.forbidden_type_defs,
            self.errors,
        );
        check_custom_error_enums(
            self.pkg_name,
            self.rel_root,
            self.rel_src,
            item,
            &self.config.forbid_custom_error_enums,
            self.errors,
        );
        if self.dual_class_active
            && matches!(item.vis, syn::Visibility::Public(_))
            && item.ident.to_string().ends_with("Config")
        {
            self.pub_enum_configs.push((
                item.ident.to_string(),
                self.rel_root.to_path_buf(),
                item.ident.span().start().line,
            ));
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if matches!(item.vis, syn::Visibility::Public(_)) {
            audit_public_sig(
                &item.sig,
                None,
                self.rel_root,
                self.config.forbid_test_backdoors,
                self.config.forbid_public_result_string,
                self.errors,
            );
        }
        visit::visit_item_fn(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if self.config.forbid_public_result_string && matches!(item.vis, syn::Visibility::Public(_))
        {
            audit_public_type_for_result_string(
                &item.ty,
                self.rel_root,
                item.ident.span().start().line,
                &format!("type `{}`", item.ident),
                self.errors,
            );
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if matches!(item.vis, syn::Visibility::Public(_)) {
            let trait_name = item.ident.to_string();
            for trait_item in &item.items {
                if let syn::TraitItem::Fn(func) = trait_item {
                    audit_public_sig(
                        &func.sig,
                        Some(&trait_name),
                        self.rel_root,
                        self.config.forbid_test_backdoors,
                        self.config.forbid_public_result_string,
                        self.errors,
                    );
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
                    audit_public_sig(
                        &func.sig,
                        Some(&type_name),
                        self.rel_root,
                        self.config.forbid_test_backdoors,
                        self.config.forbid_public_result_string,
                        self.errors,
                    );
                    let fn_name = func.sig.ident.to_string();
                    if self.dual_class_active
                        && type_name.ends_with("Config")
                        && fn_name.starts_with("with_")
                    {
                        self.errors.push(format!(
                            "Config-DualClass: {}:{} `{type_name}::{fn_name}` mechanical builder forbidden on pub-field `*Config` (mutate fields directly)",
                            self.rel_root.display(),
                            func.sig.ident.span().start().line
                        ));
                    }
                }
            }
        }
        visit::visit_item_impl(self, item);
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
        let is_root_lib = self.rel_src == Path::new("lib.rs");
        for segs in paths {
            let first = segs.first().map(String::as_str).unwrap_or("");
            let second = segs.get(1).map(String::as_str).unwrap_or("");
            if first == "tokio" && (second == "task" || segs.len() == 1) {
                self.imported_tokio_task = true;
            }
            if self.single_path_active && is_pub {
                if self
                    .config
                    .single_import_path
                    .forbid_cross_module_pub_use_crate
                    && !is_root_lib
                    && first == "crate"
                {
                    self.errors.push(format!(
                        "Single-Import-Path: {}:{} cross-module `pub use {}` creates duplicate public import path",
                        self.rel_root.display(),
                        line,
                        segs.join("::")
                    ));
                }
                if self
                    .config
                    .single_import_path
                    .forbidden_cross_crate_reexport_prefixes
                    .iter()
                    .any(|prefix| !prefix.is_empty() && first.starts_with(prefix))
                {
                    self.errors.push(format!(
                        "Single-Import-Path: {}:{} cross-crate `pub use {}` duplicates canonical import path from `{first}`",
                        self.rel_root.display(),
                        line,
                        segs.join("::")
                    ));
                }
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
        if self.config.forbid_task_local
            && mac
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
            self.errors.push(format!(
                "No-TaskLocal: {}:{} `task_local!` is forbidden",
                self.rel_root.display(),
                line
            ));
        }
        self.scan_macro_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

impl FileAuditor<'_> {
    fn audit_str_lit(&mut self, val: &str, line: usize) {
        check_neutrality(
            val,
            self.rel_root,
            line,
            "literal",
            &self.config.neutrality,
            self.errors,
        );
        for rule in &self.config.sql_hygiene_rules {
            if rule.matches(self.pkg_name, self.top_mod) {
                check_sql_hygiene(val, self.rel_root, line, rule, self.errors);
            }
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
        if self.config.forbid_task_local && first == "tokio" && second == "task_local" {
            self.errors.push(format!(
                "No-TaskLocal: {}:{} `tokio::task_local!` is forbidden",
                self.rel_root.display(),
                line
            ));
        }
        if self.forbid_from_fn {
            check_middleware_from_fn(self.pkg_name, segs, self.rel_root, line, self.errors);
        }
        if self.forbid_unmanaged_spawn {
            check_unmanaged_spawn(
                segs,
                self.imported_tokio_task,
                self.config
                    .forbid_unmanaged_tokio_spawn
                    .forbid_spawn_blocking,
                self.rel_root,
                line,
                self.errors,
            );
        }
        if self.is_pure {
            check_purity_path(
                self.pkg_name,
                segs,
                self.rel_root,
                line,
                &self.config.purity,
                self.errors,
            );
        }
        check_isolation_path(
            self.pkg_name,
            self.top_mod,
            segs,
            self.rel_root,
            line,
            &self.config.isolation_rules,
            self.errors,
        );
        check_module_direction(
            &ModulePathContext {
                pkg_name: self.pkg_name,
                top_mod: self.top_mod,
                mod_depth: self.mod_depth,
                rel_path: self.rel_root,
            },
            segs,
            line,
            &self.config.module_direction_rules,
            self.errors,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn app_thin_shell_rules_catch_from_fn_unmanaged_spawn_and_custom_error_enums() {
        let cfg = AstAuditConfig {
            forbid_axum_middleware_from_fn: MiddlewareFromFnScope::Packages(vec![
                "app-server".to_owned(),
            ]),
            forbid_unmanaged_tokio_spawn: UnmanagedSpawnRule {
                enabled: true,
                packages: vec!["app-server".to_owned()],
                allowed_paths: vec!["apps/server/src/bootstrap.rs".to_owned()],
                forbid_spawn_blocking: true,
            },
            forbid_custom_error_enums: vec![CustomErrorEnumRule::for_paths(
                &["app-server"],
                &["apps/server/src/modules"],
            )],
            ..AstAuditConfig::default()
        };

        let errs = audit_source_snippet(
            "app-server",
            Path::new("modules/orders.rs"),
            Path::new("apps/server/src/modules/orders.rs"),
            r#"
            use axum::middleware::from_fn;
            use tokio::task;
            enum OrdersError { Failed }
            fn run() {
                let _ = from_fn;
                let _ = tokio::spawn(async {});
                let _ = task::spawn(async {});
                let _ = tokio::spawn_blocking(|| {});
            }
            "#,
            false,
            &cfg,
        )
        .expect("snippet parses");

        assert!(
            errs.iter().any(|e| e.contains("No-Middleware-FromFn:")),
            "expected No-Middleware-FromFn error, got {errs:?}"
        );
        assert!(
            errs.iter()
                .filter(|e| e.contains("No-Unmanaged-Spawn:"))
                .count()
                >= 3,
            "expected No-Unmanaged-Spawn errors, got {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("No-Custom-Error-Enum:")),
            "expected No-Custom-Error-Enum error, got {errs:?}"
        );

        let bootstrap_errs = audit_source_snippet(
            "app-server",
            Path::new("bootstrap.rs"),
            Path::new("apps/server/src/bootstrap.rs"),
            r#"
            enum StartupError { Bind }
            fn boot() {
                let _ = tokio::spawn(async {});
            }
            "#,
            false,
            &cfg,
        )
        .expect("snippet parses");
        assert!(
            bootstrap_errs.is_empty(),
            "expected allowlisted bootstrap.rs to pass, got {bootstrap_errs:?}"
        );
    }

    #[test]
    fn dual_class_config_and_policy_rules_work() {
        let mut cfg = AstAuditConfig::default();
        cfg.dual_class.required_validate_trait = Some("ValidateConfig".to_owned());
        let errs = audit_source_snippet(
            "demo",
            Path::new("config.rs"),
            Path::new("crates/demo/src/config.rs"),
            r#"
            pub struct BadPolicy { pub leaked: u32 }
            pub struct BadConfig { secret: u32 }
            impl BadConfig {
                pub fn with_secret(self, _v: u32) -> Self { self }
            }
            "#,
            false,
            &cfg,
        )
        .expect("snippet parses");

        assert!(errs.iter().any(|e| e.contains("Private-Fields:")));
        assert!(errs.iter().any(|e| e.contains("is private")));
        assert!(errs.iter().any(|e| e.contains("mechanical builder")));
        assert!(errs.iter().any(|e| e.contains("#[non_exhaustive]")));
        assert!(errs.iter().any(|e| e.contains("implement `Default`")));
        assert!(
            errs.iter()
                .any(|e| e.contains("implement `ValidateConfig`"))
        );
    }

    #[test]
    fn module_direction_catches_super_and_inline_mod_depth() {
        let mut cfg = AstAuditConfig::default();
        cfg.module_direction_rules.push(ModuleDirectionRule::new(
            "demo-web",
            "protocol",
            &["layer"],
        ));

        let errs = audit_source_snippet(
            "demo-web",
            Path::new("protocol/problem.rs"),
            Path::new("crates/web/src/protocol/problem.rs"),
            "mod inner { use super::super::super::layer::RequestContext; }",
            false,
            &cfg,
        )
        .expect("snippet parses");
        assert!(
            errs.iter().any(|e| e.contains("Module-Direction:")),
            "expected inline super:: bypass error, got {errs:?}"
        );

        let local_errs = audit_source_snippet(
            "demo-web",
            Path::new("protocol/problem.rs"),
            Path::new("crates/web/src/protocol/problem.rs"),
            "mod inner { use super::super::layer::LocalHelper; }",
            false,
            &cfg,
        )
        .expect("snippet parses");
        assert!(
            local_errs.is_empty(),
            "expected intra-protocol super:: to pass, got {local_errs:?}"
        );
    }

    #[test]
    fn purity_and_public_api_redlines_trigger() {
        let cfg = AstAuditConfig::default();
        let errs = audit_source_snippet(
            "demo-core",
            Path::new("logic.rs"),
            Path::new("crates/core/src/logic.rs"),
            r#"
            use std::time::SystemTime;
            use std::fs::read;
            tokio::task_local! { static X: u32; }
            pub fn reset_for_tests() -> Result<(), String> {
                let _ = SystemTime::now();
                let _ = read;
                Ok(())
            }
            "#,
            true,
            &cfg,
        )
        .expect("snippet parses");

        assert!(
            errs.iter()
                .any(|e| e.contains("Purity:") && e.contains("SystemTime"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("Purity:") && e.contains("std::fs"))
        );
        assert!(errs.iter().any(|e| e.contains("No-TaskLocal:")));
        assert!(errs.iter().any(|e| e.contains("No-Test-Backdoor:")));
        assert!(errs.iter().any(|e| e.contains("No-Result-String:")));
    }
}
