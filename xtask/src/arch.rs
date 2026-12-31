//! `svrkit`-specific Role-DAG (`core` -> `capability` -> `testing`), workspace dependency
//! centralization, README version sync, Markdown link integrity, and `SK-AR-02` `cargo tree`
//! isolation policies delegated to [`svrkit_arch_gate`].

use std::path::Path;

use svrkit_arch_gate::{
    CargoMetadata, DependencyEdge, DependencyKind, MarkdownLinksConfig, RoleDagConfig,
    TreeIsolationProbe,
};

use crate::log_out;

fn svrkit_role_dag_config() -> RoleDagConfig {
    let mut cfg = RoleDagConfig::default();
    cfg.metadata_namespace = "svrkit".to_owned();
    cfg.allowed_roles = vec![
        "core".to_owned(),
        "capability".to_owned(),
        "testing".to_owned(),
        "example".to_owned(),
        "tooling".to_owned(),
    ];
    cfg.unpublishable_roles = vec![
        "testing".to_owned(),
        "example".to_owned(),
        "tooling".to_owned(),
    ];
    cfg.purity_exempt_roles = vec!["tooling".to_owned(), "example".to_owned()];
    cfg
}

fn check_svrkit_role_edge(edge: DependencyEdge<'_>) -> Option<String> {
    match edge.kind {
        DependencyKind::Normal | DependencyKind::Build => {
            let violation = match edge.src_role {
                "core" if edge.dst_role != "core" => {
                    Some("Role-DAG: core crate must only depend on core")
                }
                "capability" if matches!(edge.dst_role, "testing" | "example" | "tooling") => {
                    Some("Role-DAG: capability crate must not depend on testing/example/tooling")
                }
                "testing" if matches!(edge.dst_role, "example" | "tooling") => {
                    Some("Role-DAG: testing crate must not depend on example/tooling")
                }
                "example" if matches!(edge.dst_role, "tooling" | "example") => {
                    Some("Role-DAG: example must not depend on tooling/example")
                }
                _ => None,
            };
            violation.map(|msg| {
                format!(
                    "{msg} (`{}` -> `{}` via {} dependency)",
                    edge.src_pkg,
                    edge.dst_pkg,
                    edge.kind.label()
                )
            })
        }
        DependencyKind::Dev
            if edge.src_role == "core" && matches!(edge.dst_role, "capability" | "testing") =>
        {
            Some(format!(
                "Role-DAG: core crate must not dev-depend on capability/testing (`{}` -> `{}`)",
                edge.src_pkg, edge.dst_pkg
            ))
        }
        DependencyKind::Dev => None,
    }
}

pub fn verify_roles_and_dag(metadata: &CargoMetadata) -> Result<(), String> {
    svrkit_arch_gate::verify_roles_and_dag(
        metadata,
        &svrkit_role_dag_config(),
        check_svrkit_role_edge,
    )
    .map_err(|err| err.to_string())
}

pub fn verify_workspace_deps_centralized(
    root: &Path,
    metadata: &CargoMetadata,
) -> Result<(), String> {
    svrkit_arch_gate::verify_workspace_deps_centralized(root, metadata)
        .map_err(|err| err.to_string())
}

pub fn verify_readme_version(root: &Path) -> Result<(), String> {
    svrkit_arch_gate::verify_readme_version(root).map_err(|err| err.to_string())
}

pub fn verify_markdown_links(root: &Path) -> Result<(), String> {
    svrkit_arch_gate::verify_markdown_links(root, &MarkdownLinksConfig::default())
        .map_err(|err| err.to_string())
}

pub fn verify_cargo_tree_isolation(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    const STRICT: &[&str] = &[
        "tokio",
        "hyper",
        "reqwest",
        "rustls",
        "sqlx",
        "getrandom",
        "dotenvy",
    ];
    const CORE_CONFIG_NO_NET: &[&str] =
        &["tokio", "hyper", "reqwest", "rustls", "sqlx", "getrandom"];
    const PURE_EDGE_FORBIDDEN: &[&str] = &["tokio", "reqwest", "hyper", "axum"];

    let mut core_strict = TreeIsolationProbe::new(
        "svrkit-core",
        "SK-AR-02",
        &["--no-default-features"],
        STRICT,
    );
    core_strict
        .forbid_direct_normal_deps
        .push("getrandom".to_owned());

    let probes = vec![
        core_strict,
        TreeIsolationProbe::new(
            "svrkit-core",
            "SK-AR-02",
            &["--no-default-features", "--features", "toml,dotenv"],
            CORE_CONFIG_NO_NET,
        ),
        TreeIsolationProbe::new(
            "svrkit-authn",
            "SK-AR-02",
            &["--no-default-features"],
            &["tokio"],
        ),
        TreeIsolationProbe::new(
            "svrkit-object-store",
            "SK-AR-02",
            &["--no-default-features"],
            PURE_EDGE_FORBIDDEN,
        ),
        TreeIsolationProbe::new(
            "svrkit-openapi",
            "SK-AR-02",
            &["--no-default-features"],
            PURE_EDGE_FORBIDDEN,
        ),
        TreeIsolationProbe::new(
            "svrkit-db",
            "SK-AR-02",
            &["--all-features"],
            &["axum", "svrkit-web"],
        ),
    ];

    svrkit_arch_gate::verify_cargo_tree_isolation(root, metadata, &probes)
        .map_err(|err| err.to_string())?;
    log_out("  ok: cargo tree isolation verified");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;
    use svrkit_arch_gate::{Dependency, Package};

    use super::*;

    fn mk_pkg(
        name: &str,
        role: &str,
        publish: Option<Vec<String>>,
        deps: Vec<(&str, Option<&str>)>,
    ) -> Package {
        Package {
            id: format!("{name}-id"),
            name: name.to_owned(),
            manifest_path: PathBuf::from(format!("{name}/Cargo.toml")),
            publish,
            dependencies: deps
                .into_iter()
                .map(|(dep_name, kind)| Dependency {
                    name: dep_name.to_owned(),
                    kind: kind.map(str::to_owned),
                })
                .collect(),
            metadata: Some(json!({
                "svrkit": {
                    "role": role,
                    "pure": role == "core"
                }
            })),
        }
    }

    #[test]
    fn roles_dag_enforces_publish_false_build_deps_and_core_dev_deps() {
        let meta = CargoMetadata {
            workspace_members: vec![
                "core-pkg-id".to_owned(),
                "cap-pkg-id".to_owned(),
                "test-pkg-id".to_owned(),
                "ex-pkg-id".to_owned(),
            ],
            packages: vec![
                mk_pkg("core-pkg", "core", None, vec![("cap-pkg", Some("dev"))]),
                mk_pkg(
                    "cap-pkg",
                    "capability",
                    None,
                    vec![("test-pkg", Some("build"))],
                ),
                mk_pkg("test-pkg", "testing", None, vec![]),
                mk_pkg("ex-pkg", "example", Some(Vec::new()), vec![]),
            ],
        };
        let err = verify_roles_and_dag(&meta).expect_err("must reject violations");
        assert!(
            err.contains("Publish-Policy: `test-pkg`"),
            "missing publish=false error: {err}"
        );
        assert!(
            err.contains("via build dependency"),
            "missing build-dependency DAG error: {err}"
        );
        assert!(
            err.contains("core crate must not dev-depend on capability/testing"),
            "missing core dev-dep error: {err}"
        );
    }
}
