#![forbid(unsafe_code)]
//! Reusable Cargo metadata, Role-DAG, documentation link, and `syn` AST architecture audit library.
//!
//! Designed for Rust workspace `xtask` runners (`svrkit`, `bizkit`, `sport`, and downstream apps)
//! to share deterministic governance checks without duplicating AST or metadata auditing code.

mod ast;
mod ast_app;
mod ast_layout;
mod ast_purity;
mod ast_sql;
mod cargo;
mod dag;
mod docs;
mod error;
mod metadata;

pub use ast::{AstAuditConfig, audit_source_snippet, audit_workspace_sources};
pub use ast_app::{
    CustomErrorEnumRule, DualClassConfig, ForbiddenTypeDefRule, MiddlewareFromFnScope,
    RequiredTraitImplRule, UnmanagedSpawnRule,
};
pub use ast_layout::{LineLimits, SingleImportPathConfig};
pub use ast_purity::{IsolationRule, ModuleDirectionRule, NeutralityConfig, PurityConfig};
pub use ast_sql::{InfraTableAllowlist, SqlHygieneRule, check_sql_hygiene};
pub use cargo::{
    collect_files_with_ext, is_offline_env, load_workspace_metadata, redact_secret,
    run_cargo_output,
};
pub use dag::{
    DependencyEdge, DependencyKind, RoleDagConfig, RoleEdgeMatrix, TreeIsolationProbe,
    verify_cargo_tree_isolation, verify_roles_and_dag, verify_workspace_deps_centralized,
};
pub use docs::{
    MarkdownLinksConfig, ReadmeVersionConfig, verify_markdown_links, verify_readme_version,
    verify_readme_version_with_config,
};
pub use error::{GateError, finish_violations};
pub use metadata::{CargoMetadata, Dependency, Package, PackageRoleMetadata};
