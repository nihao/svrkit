//! `svrkit`-specific AST audit policy configured on top of [`svrkit_arch_gate`]:
//! - `SK-AR-02` purity, core/DB protocol isolation, DDL allowlist, PG `<schema>.` hygiene
//! - `SK-AR-07` product neutrality
//! - `svrkit-web` 6-tier intra-crate module DAG + `No-Middleware-FromFn`
//! - `svrkit-db` `DB-No-Erasure` + `shared`/`pg`/`sqlite` isolation
//! - `L1-Domain-Error` (`SafeDiagnosticError` + `From<_> for ApplicationError`)
//! - Dual-class `*Config`/`*Policy` + `ValidateConfig`, `G2`/`G7`, single-import-path, SLOC/lines

use std::path::Path;

use svrkit_arch_gate::{
    AstAuditConfig, CargoMetadata, ForbiddenTypeDefRule, InfraTableAllowlist, IsolationRule,
    LineLimits, MiddlewareFromFnScope, ModuleDirectionRule, RequiredTraitImplRule, SqlHygieneRule,
};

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

fn owned(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

pub fn svrkit_ast_config() -> AstAuditConfig {
    let mut cfg = AstAuditConfig::default();
    cfg.metadata_namespace = "svrkit".to_owned();
    cfg.default_line_limits = LineLimits {
        max_prod_sloc: Some(1_100),
        max_physical_lines: Some(1_200),
    };

    // Purity (`SK-AR-02`)
    cfg.purity.tag = "SK-AR-02".to_owned();
    cfg.purity.package_forbidden_two_seg_paths.push((
        "svrkit-core".to_owned(),
        "ring".to_owned(),
        "rand".to_owned(),
    ));

    // Dual-class `*Config` / `*Policy` + `ValidateConfig`
    cfg.dual_class.required_validate_trait = Some("ValidateConfig".to_owned());

    // Single import path & duplicate `pub const` buckets
    cfg.single_import_path
        .forbidden_cross_crate_reexport_prefixes = owned(&["svrkit_"]);
    cfg.single_import_path
        .root_single_path_crates
        .insert("svrkit-openapi".to_owned(), Vec::new());
    cfg.single_import_path
        .root_single_path_crates
        .insert("svrkit-object-store".to_owned(), Vec::new());
    cfg.single_import_path
        .root_single_path_crates
        .insert("svrkit-http-client".to_owned(), owned(&["oidc"]));
    cfg.single_import_path
        .const_bucket_top_mods
        .insert("svrkit-db".to_owned(), owned(&["pg", "sqlite"]));

    // Neutrality (`SK-AR-07`)
    cfg.neutrality.tag = "SK-AR-07".to_owned();
    cfg.neutrality.forbidden_substrings = owned(NEUTRALITY_TERMS);
    cfg.neutrality.forbidden_words = owned(&["sport"]);

    // `svrkit-web` No-Middleware-FromFn
    cfg.forbid_axum_middleware_from_fn =
        MiddlewareFromFnScope::Packages(vec!["svrkit-web".to_owned()]);

    // Symbol & protocol isolation rules
    cfg.isolation_rules = vec![
        IsolationRule {
            package: "svrkit-core".to_owned(),
            top_mod: None,
            tag: "Core-Isolation".to_owned(),
            forbidden_idents: owned(CORE_FORBIDDEN),
            forbidden_first_segments: owned(CORE_FORBIDDEN),
            forbidden_two_seg_paths: Vec::new(),
        },
        IsolationRule {
            package: "svrkit-db".to_owned(),
            top_mod: None,
            tag: "DB-Isolation".to_owned(),
            forbidden_idents: owned(DB_FORBIDDEN),
            forbidden_first_segments: owned(DB_FORBIDDEN),
            forbidden_two_seg_paths: Vec::new(),
        },
        IsolationRule {
            package: "svrkit-db".to_owned(),
            top_mod: Some("shared".to_owned()),
            tag: "DB-No-Erasure".to_owned(),
            forbidden_idents: Vec::new(),
            forbidden_first_segments: Vec::new(),
            forbidden_two_seg_paths: [
                "Postgres",
                "PgPool",
                "PgConnection",
                "postgres",
                "Sqlite",
                "SqlitePool",
                "SqliteConnection",
                "sqlite",
            ]
            .iter()
            .map(|ty| ("sqlx".to_owned(), (*ty).to_owned()))
            .collect(),
        },
        IsolationRule {
            package: "svrkit-web".to_owned(),
            top_mod: Some("protocol".to_owned()),
            tag: "Module-Direction".to_owned(),
            forbidden_idents: Vec::new(),
            forbidden_first_segments: owned(&["axum", "tower", "hyper", "tokio"]),
            forbidden_two_seg_paths: Vec::new(),
        },
        IsolationRule {
            package: "svrkit-web".to_owned(),
            top_mod: Some("layer".to_owned()),
            tag: "Module-Direction".to_owned(),
            forbidden_idents: Vec::new(),
            forbidden_first_segments: owned(&["axum"]),
            forbidden_two_seg_paths: Vec::new(),
        },
    ];

    // Intra-crate module direction DAG (`svrkit-web` 6-tier + `svrkit-db` backend isolation)
    cfg.module_direction_rules = vec![
        ModuleDirectionRule::new(
            "svrkit-web",
            "protocol",
            &["layer", "extract", "response", "server", "routing"],
        ),
        ModuleDirectionRule::new(
            "svrkit-web",
            "layer",
            &["extract", "response", "server", "routing"],
        ),
        ModuleDirectionRule::new("svrkit-web", "response", &["extract", "routing", "server"]),
        ModuleDirectionRule::new("svrkit-web", "extract", &["routing", "server"]),
        ModuleDirectionRule::new("svrkit-web", "routing", &["server"]),
        ModuleDirectionRule::new("svrkit-db", "shared", &["pg", "sqlite"]),
        ModuleDirectionRule::new("svrkit-db", "pg", &["sqlite"]),
        ModuleDirectionRule::new("svrkit-db", "sqlite", &["pg"]),
    ];

    // `DB-No-Erasure` forbidden shared wrapper definitions
    cfg.forbidden_type_defs = vec![ForbiddenTypeDefRule {
        package: "svrkit-db".to_owned(),
        top_mod: Some("shared".to_owned()),
        tag: "DB-No-Erasure".to_owned(),
        only_public: true,
        forbidden_struct_names: owned(&["Db", "DbTx", "DbQuery", "DbRow"]),
        forbidden_enum_prefixes: owned(&["Db"]),
    }];

    // SQL hygiene: R5 infra table allowlist across all `svrkit-db`, PG-Hygiene across `svrkit-db::pg`
    cfg.sql_hygiene_rules = vec![
        SqlHygieneRule {
            package: "svrkit-db".to_owned(),
            top_mods: Vec::new(),
            check_pg_qualified_targets: false,
            infra_table_allowlist: Some(InfraTableAllowlist {
                tag: "R5".to_owned(),
                allowed_tables: owned(INFRA_TABLES),
            }),
        },
        SqlHygieneRule::pg_qualified("svrkit-db", &["pg"]),
    ];

    // `L1-Domain-Error`: SafeDiagnosticError + From<E> for ApplicationError
    cfg.required_trait_impls = L1_DOMAIN_ERRORS
        .iter()
        .map(|&(pkg, err_name)| RequiredTraitImplRule {
            package: pkg.to_owned(),
            type_name: err_name.to_owned(),
            tag: "L1-Domain-Error".to_owned(),
            required_traits: owned(&["SafeDiagnosticError"]),
            required_from_into: owned(&["ApplicationError"]),
        })
        .collect();

    cfg
}

pub fn audit_workspace_sources(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    svrkit_arch_gate::audit_workspace_sources(root, metadata, &svrkit_ast_config())
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use svrkit_arch_gate::audit_source_snippet;

    use super::*;

    fn audit_snippet(pkg_name: &str, rel_src: &str, src: &str) -> Vec<String> {
        let rel = Path::new(rel_src);
        audit_source_snippet(pkg_name, rel, rel, src, false, &svrkit_ast_config())
            .expect("valid rust snippet")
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

        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "mod inner { use super::super::super::layer::RequestContext; }",
        );
        assert!(
            errs.iter().any(|e| e.contains("Module-Direction:")),
            "expected inline mod super::super::super:: bypass error, got {errs:?}"
        );

        let errs = audit_snippet(
            "svrkit-web",
            "protocol/problem.rs",
            "mod inner { use super::super::layer::LocalHelper; }",
        );
        assert!(
            errs.is_empty(),
            "expected inline mod super::super:: to stay within top_mod, got {errs:?}"
        );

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
