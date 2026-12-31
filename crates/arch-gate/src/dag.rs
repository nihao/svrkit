//! Workspace Role-DAG verification, `[workspace.dependencies]` centralization, and
//! `cargo tree` dependency-isolation probes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::cargo::run_cargo_output;
use crate::error::{GateError, finish_violations};
use crate::metadata::{CargoMetadata, PackageRoleMetadata};

/// Configuration for [`verify_roles_and_dag`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RoleDagConfig {
    /// Table name under `[package.metadata.<metadata_namespace>]` (for example `"svrkit"`,
    /// `"bizkit"`, or `"sport"`).
    pub metadata_namespace: String,
    /// Allowed role identifiers. When empty, any non-empty role string is accepted.
    pub allowed_roles: Vec<String>,
    /// Require every workspace member to declare `[package.metadata.<metadata_namespace>]`.
    pub require_metadata: bool,
    /// Roles that must explicitly declare `publish = false`.
    pub unpublishable_roles: Vec<String>,
    /// Roles exempt from purity metadata declarations (`pure` / `pure_default`).
    pub purity_exempt_roles: Vec<String>,
    /// Enforce that non-exempt roles declare `pure` or `pure_default = true`, and that
    /// `pure = true` does not set `io_modules`/`pure_modules`.
    pub enforce_purity_metadata: bool,
    /// Detect cycles across workspace normal and build dependency edges.
    pub check_cycles: bool,
}

impl Default for RoleDagConfig {
    fn default() -> Self {
        Self {
            metadata_namespace: "svrkit".to_owned(),
            allowed_roles: Vec::new(),
            require_metadata: true,
            unpublishable_roles: Vec::new(),
            purity_exempt_roles: vec!["tooling".to_owned(), "example".to_owned()],
            enforce_purity_metadata: true,
            check_cycles: true,
        }
    }
}

/// Dependency edge classification reported to Role-DAG predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    /// Normal `[dependencies]` edge.
    Normal,
    /// `[build-dependencies]` edge.
    Build,
    /// `[dev-dependencies]` edge.
    Dev,
}

impl DependencyKind {
    /// Human-readable label for diagnostics (`"normal"`, `"build"`, or `"dev"`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Build => "build",
            Self::Dev => "dev",
        }
    }

    fn from_raw(raw: Option<&str>) -> Option<Self> {
        match raw {
            None => Some(Self::Normal),
            Some("build") => Some(Self::Build),
            Some("dev") => Some(Self::Dev),
            _ => None,
        }
    }
}

/// Directed workspace-internal dependency edge inspected by [`verify_roles_and_dag`].
#[derive(Debug, Clone, Copy)]
pub struct DependencyEdge<'a> {
    /// Source package name.
    pub src_pkg: &'a str,
    /// Source package role.
    pub src_role: &'a str,
    /// Destination package name.
    pub dst_pkg: &'a str,
    /// Destination package role.
    pub dst_role: &'a str,
    /// Dependency kind (`Normal`, `Build`, or `Dev`).
    pub kind: DependencyKind,
}

/// Declarative allowed-edge matrix helper for workspaces that prefer table-driven role rules.
#[derive(Debug, Clone, Default)]
pub struct RoleEdgeMatrix {
    /// Map of `src_role -> allowed dst_roles` for normal and build dependencies.
    pub allowed_normal: BTreeMap<String, BTreeSet<String>>,
    /// Optional map of `src_role -> allowed dst_roles` for dev dependencies.
    /// Roles absent from this map are unconstrained for dev dependencies.
    pub allowed_dev: BTreeMap<String, BTreeSet<String>>,
}

impl RoleEdgeMatrix {
    /// Evaluate `edge` against this matrix, returning a diagnostic message on violation.
    #[must_use]
    pub fn check(&self, edge: DependencyEdge<'_>) -> Option<String> {
        match edge.kind {
            DependencyKind::Normal | DependencyKind::Build => {
                let allowed = self.allowed_normal.get(edge.src_role)?;
                if !allowed.contains(edge.dst_role) {
                    return Some(format!(
                        "Role-DAG: role `{}` must not depend on role `{}` (`{}` -> `{}` via {} dependency)",
                        edge.src_role,
                        edge.dst_role,
                        edge.src_pkg,
                        edge.dst_pkg,
                        edge.kind.label()
                    ));
                }
                None
            }
            DependencyKind::Dev => {
                let allowed = self.allowed_dev.get(edge.src_role)?;
                if !allowed.contains(edge.dst_role) {
                    return Some(format!(
                        "Role-DAG: role `{}` must not dev-depend on role `{}` (`{}` -> `{}`)",
                        edge.src_role, edge.dst_role, edge.src_pkg, edge.dst_pkg
                    ));
                }
                None
            }
        }
    }
}

/// Verify workspace package role metadata, `publish = false` policy, role-directed dependency
/// edges, and acyclicity across workspace normal/build dependencies.
pub fn verify_roles_and_dag<F>(
    metadata: &CargoMetadata,
    config: &RoleDagConfig,
    check_edge: F,
) -> Result<(), GateError>
where
    F: Fn(DependencyEdge<'_>) -> Option<String>,
{
    let pkgs = metadata.workspace_packages();
    let mut roles: BTreeMap<&str, String> = BTreeMap::new();
    let mut errors = Vec::new();
    let ns = config.metadata_namespace.as_str();

    for pkg in &pkgs {
        let meta = match pkg.role_metadata(ns) {
            Ok(Some(m)) => m,
            Ok(None) => {
                if config.require_metadata {
                    errors.push(format!("{}: missing [package.metadata.{ns}]", pkg.name));
                }
                continue;
            }
            Err(err) => {
                errors.push(err.to_string());
                continue;
            }
        };

        let Some(role) = validate_role(&pkg.name, &meta, config, &mut errors) else {
            continue;
        };
        if config.unpublishable_roles.iter().any(|r| r == role) && !pkg.is_unpublishable() {
            errors.push(format!(
                "Publish-Policy: `{}` (role `{role}`) must declare `publish = false`",
                pkg.name
            ));
        }
        if config.enforce_purity_metadata && !config.purity_exempt_roles.iter().any(|r| r == role) {
            if meta.pure.is_none() && meta.pure_default != Some(true) {
                errors.push(format!(
                    "{}: missing `pure` or `pure_default = true`",
                    pkg.name
                ));
            }
            if meta.pure == Some(true)
                && (!meta.io_modules.is_empty() || !meta.pure_modules.is_empty())
            {
                errors.push(format!(
                    "{}: `pure = true` cannot set module lists",
                    pkg.name
                ));
            }
        }
        roles.insert(pkg.name.as_str(), role.to_owned());
    }

    let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for pkg in &pkgs {
        let Some(src_role) = roles.get(pkg.name.as_str()).map(String::as_str) else {
            continue;
        };
        let edges = graph.entry(pkg.name.as_str()).or_default();
        for dep in &pkg.dependencies {
            let Some(dst_role) = roles.get(dep.name.as_str()).map(String::as_str) else {
                continue;
            };
            let Some(kind) = DependencyKind::from_raw(dep.kind.as_deref()) else {
                continue;
            };
            if matches!(kind, DependencyKind::Normal | DependencyKind::Build) {
                edges.push(dep.name.as_str());
            }
            let edge = DependencyEdge {
                src_pkg: pkg.name.as_str(),
                src_role,
                dst_pkg: dep.name.as_str(),
                dst_role,
                kind,
            };
            if let Some(msg) = check_edge(edge) {
                errors.push(msg);
            }
        }
    }

    if config.check_cycles {
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        for &node in graph.keys() {
            if state.get(node).copied().unwrap_or(0) == 0
                && let Some(cycle) = find_cycle(node, &graph, &mut state)
            {
                errors.push(format!("DAG cycle involving `{cycle}`"));
                break;
            }
        }
    }

    finish_violations(errors)
}

fn validate_role<'a>(
    pkg_name: &str,
    meta: &'a PackageRoleMetadata,
    config: &RoleDagConfig,
    errors: &mut Vec<String>,
) -> Option<&'a str> {
    let ns = config.metadata_namespace.as_str();
    let Some(role) = meta.role.as_deref().filter(|r| !r.is_empty()) else {
        let expected = if config.allowed_roles.is_empty() {
            "non-empty role".to_owned()
        } else {
            config.allowed_roles.join("|")
        };
        errors.push(format!(
            "{pkg_name}: invalid/missing metadata.{ns}.role (expected {expected})"
        ));
        return None;
    };
    if !config.allowed_roles.is_empty() && !config.allowed_roles.iter().any(|r| r == role) {
        errors.push(format!(
            "{pkg_name}: invalid/missing metadata.{ns}.role `{role}` (expected {})",
            config.allowed_roles.join("|")
        ));
        return None;
    }
    Some(role)
}

fn find_cycle<'a>(
    node: &'a str,
    graph: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Option<&'a str> {
    state.insert(node, 1);
    for &next in graph.get(node).into_iter().flatten() {
        match state.get(next).copied().unwrap_or(0) {
            1 => return Some(next),
            0 => {
                if let Some(cycle) = find_cycle(next, graph, state) {
                    return Some(cycle);
                }
            }
            _ => {}
        }
    }
    state.insert(node, 2);
    None
}

/// Verify that no workspace member `Cargo.toml` hardcodes dependency versions instead of
/// inheriting from `[workspace.dependencies]`.
pub fn verify_workspace_deps_centralized(
    root: &Path,
    metadata: &CargoMetadata,
) -> Result<(), GateError> {
    let mut errors = Vec::new();
    for pkg in metadata.workspace_packages() {
        let raw = fs::read_to_string(&pkg.manifest_path)
            .map_err(|err| GateError::io(&pkg.manifest_path, err))?;
        let rel = pkg
            .manifest_path
            .strip_prefix(root)
            .unwrap_or(&pkg.manifest_path);
        let mut in_deps = false;
        for (idx, raw_line) in raw.lines().enumerate() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line.trim_matches(|c| c == '[' || c == ']').trim();
                in_deps = matches!(
                    sec,
                    "dependencies" | "dev-dependencies" | "build-dependencies"
                ) || sec.ends_with(".dependencies")
                    || sec.ends_with(".dev-dependencies")
                    || sec.ends_with(".build-dependencies");
                continue;
            }
            if in_deps && let Some((lhs, rhs)) = line.split_once('=') {
                let rhs = rhs.trim();
                if rhs.starts_with('"') || rhs.contains("version =") || rhs.contains("version=") {
                    errors.push(format!(
                        "{}:{}: hardcoded version for `{}`",
                        rel.display(),
                        idx + 1,
                        lhs.trim()
                    ));
                }
            }
        }
    }
    finish_violations(errors)
}

/// Specification for a single `cargo tree` dependency-isolation probe.
#[derive(Debug, Clone)]
pub struct TreeIsolationProbe {
    /// Target workspace package name.
    pub package: String,
    /// Diagnostic tag prefix (for example `"SK-AR-02"` or `"Tree-Isolation"`).
    pub tag: String,
    /// Additional flags passed to `cargo tree` (for example `["--no-default-features"]`).
    pub extra_args: Vec<String>,
    /// Crate names forbidden from appearing anywhere in the transitive normal dependency tree.
    pub forbidden_crates: Vec<String>,
    /// Crate names forbidden as direct normal dependencies of `package`.
    pub forbid_direct_normal_deps: Vec<String>,
}

impl TreeIsolationProbe {
    /// Create a probe forbidding `forbidden_crates` in `cargo tree -e normal -p <package> <extra_args>`.
    #[must_use]
    pub fn new(
        package: impl Into<String>,
        tag: impl Into<String>,
        extra_args: &[&str],
        forbidden_crates: &[&str],
    ) -> Self {
        Self {
            package: package.into(),
            tag: tag.into(),
            extra_args: extra_args.iter().map(|s| (*s).to_owned()).collect(),
            forbidden_crates: forbidden_crates.iter().map(|s| (*s).to_owned()).collect(),
            forbid_direct_normal_deps: Vec::new(),
        }
    }
}

/// Execute all configured [`TreeIsolationProbe`]s whose target package exists in the workspace.
pub fn verify_cargo_tree_isolation(
    root: &Path,
    metadata: &CargoMetadata,
    probes: &[TreeIsolationProbe],
) -> Result<(), GateError> {
    let pkgs = metadata.workspace_packages();
    let pkg_map: BTreeMap<&str, &crate::metadata::Package> =
        pkgs.iter().map(|p| (p.name.as_str(), *p)).collect();
    let mut errors = Vec::new();

    for probe in probes {
        let Some(&pkg) = pkg_map.get(probe.package.as_str()) else {
            continue;
        };
        if !probe.forbidden_crates.is_empty() {
            let mut args = vec![
                "tree".to_owned(),
                "-e".to_owned(),
                "normal".to_owned(),
                "-p".to_owned(),
                probe.package.clone(),
            ];
            args.extend(probe.extra_args.iter().cloned());
            args.extend([
                "--prefix".to_owned(),
                "none".to_owned(),
                "--format".to_owned(),
                "{p}".to_owned(),
            ]);
            let output = run_cargo_output(root, &args, None)?;
            let found: BTreeSet<&str> = output
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .filter(|name| probe.forbidden_crates.iter().any(|f| f == name))
                .collect();
            if !found.is_empty() {
                errors.push(format!(
                    "{}: `cargo tree -p {} {}` pulled forbidden: {}",
                    probe.tag,
                    probe.package,
                    probe.extra_args.join(" "),
                    found.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        for direct_dep in &probe.forbid_direct_normal_deps {
            if pkg
                .dependencies
                .iter()
                .any(|d| d.kind.is_none() && d.name == *direct_dep)
            {
                errors.push(format!(
                    "{}: {} must not directly depend on `{direct_dep}`",
                    probe.tag, probe.package
                ));
            }
        }
    }

    finish_violations(errors)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use crate::metadata::{Dependency, Package};

    fn mk_pkg(
        ns: &str,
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
                ns: {
                    "role": role,
                    "pure": role == "core" || role == "domain"
                }
            })),
        }
    }

    #[test]
    fn roles_dag_supports_custom_namespace_and_matrix() {
        let meta = CargoMetadata {
            workspace_members: vec![
                "sport-domain-id".to_owned(),
                "sport-server-id".to_owned(),
                "sport-tools-id".to_owned(),
            ],
            packages: vec![
                mk_pkg(
                    "sport",
                    "sport-domain",
                    "domain",
                    None,
                    vec![("sport-server", Some("dev"))],
                ),
                mk_pkg(
                    "sport",
                    "sport-server",
                    "app",
                    Some(Vec::new()),
                    vec![("sport-tools", Some("build"))],
                ),
                mk_pkg("sport", "sport-tools", "tooling", None, vec![]),
            ],
        };
        let cfg = RoleDagConfig {
            metadata_namespace: "sport".to_owned(),
            allowed_roles: vec!["domain".to_owned(), "app".to_owned(), "tooling".to_owned()],
            unpublishable_roles: vec!["tooling".to_owned()],
            purity_exempt_roles: vec!["tooling".to_owned(), "app".to_owned()],
            ..RoleDagConfig::default()
        };

        let mut matrix = RoleEdgeMatrix::default();
        matrix
            .allowed_normal
            .insert("domain".to_owned(), BTreeSet::from(["domain".to_owned()]));
        matrix.allowed_normal.insert(
            "app".to_owned(),
            BTreeSet::from(["domain".to_owned(), "app".to_owned()]),
        );
        matrix
            .allowed_dev
            .insert("domain".to_owned(), BTreeSet::from(["domain".to_owned()]));

        let err = verify_roles_and_dag(&meta, &cfg, |edge| matrix.check(edge))
            .expect_err("must reject violations")
            .to_string();
        assert!(
            err.contains("Publish-Policy: `sport-tools`"),
            "missing publish=false error: {err}"
        );
        assert!(
            err.contains("via build dependency"),
            "missing build-dep DAG error: {err}"
        );
        assert!(
            err.contains("must not dev-depend"),
            "missing dev-dep DAG error: {err}"
        );
    }

    #[test]
    fn roles_dag_detects_cycles() {
        let meta = CargoMetadata {
            workspace_members: vec!["a-id".to_owned(), "b-id".to_owned()],
            packages: vec![
                mk_pkg("bizkit", "a", "capability", None, vec![("b", None)]),
                mk_pkg("bizkit", "b", "capability", None, vec![("a", None)]),
            ],
        };
        let cfg = RoleDagConfig {
            metadata_namespace: "bizkit".to_owned(),
            allowed_roles: vec!["capability".to_owned()],
            ..RoleDagConfig::default()
        };
        let err = verify_roles_and_dag(&meta, &cfg, |_| None)
            .expect_err("must detect cycle")
            .to_string();
        assert!(err.contains("DAG cycle"), "expected cycle error, got {err}");
    }
}
