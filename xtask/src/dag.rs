//! `SK-AR-01` & `SK-AR-02` workspace DAG, normal-dependency, feature-gating, and target checks
//! backed by minimal serde deserialization of `cargo metadata --no-deps --format-version 1`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// Allowed direct workspace dependency edges (`package -> &[allowed_workspace_deps]`).
const ALLOWED_WORKSPACE_EDGES: &[(&str, &[&str])] = &[
    ("svrkit-core", &[]),
    ("svrkit-auth", &["svrkit-core"]),
    ("svrkit-config", &["svrkit-core"]),
    ("svrkit-runtime", &["svrkit-core"]),
    (
        "svrkit-http",
        &["svrkit-core", "svrkit-runtime", "svrkit-auth"],
    ),
    (
        "svrkit-host",
        &[
            "svrkit-core",
            "svrkit-http",
            "svrkit-runtime",
            "svrkit-config",
        ],
    ),
    (
        "svrkit-testing",
        &[
            "svrkit-core",
            "svrkit-host",
            "svrkit-http",
            "svrkit-runtime",
            "svrkit-config",
        ],
    ),
    (
        "svrkit-client",
        &["svrkit-core", "svrkit-runtime", "svrkit-config"],
    ),
    ("svrkit-storage", &["svrkit-core", "svrkit-runtime"]),
    ("svrkit-openapi", &["svrkit-core"]),
    ("svrkit-db-sqlite", &["svrkit-core", "svrkit-runtime"]),
    ("svrkit-db-postgres", &["svrkit-core", "svrkit-runtime"]),
    ("svrkit-mcp", &["svrkit-core", "svrkit-http"]),
    (
        "svrkit",
        &[
            "svrkit-core",
            "svrkit-auth",
            "svrkit-config",
            "svrkit-runtime",
            "svrkit-http",
            "svrkit-host",
            "svrkit-testing",
            "svrkit-client",
            "svrkit-storage",
            "svrkit-openapi",
            "svrkit-db-sqlite",
            "svrkit-db-postgres",
            "svrkit-mcp",
        ],
    ),
    ("xtask", &[]),
];

/// Optional adapter and lower-layer crates that must never depend on `svrkit-host` (`SK-AR-01`).
const ADAPTERS_FORBIDDEN_HOST: &[&str] = &[
    "svrkit-core",
    "svrkit-auth",
    "svrkit-config",
    "svrkit-runtime",
    "svrkit-http",
    "svrkit-client",
    "svrkit-storage",
    "svrkit-openapi",
    "svrkit-db-sqlite",
    "svrkit-db-postgres",
    "svrkit-mcp",
];

/// Pure L0 crates whose normal dependencies are audited under `SK-AR-02`.
const PURE_CORE_CRATES: &[&str] = &["svrkit-core", "svrkit-auth"];

const FORBIDDEN_PURE_DEPS: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "rusqlite",
    "sqlx",
    "rmcp",
    "dotenvy",
];

/// Workspace crates that must remain optional on the root `svrkit` facade so default `http+host`
/// never pulls auth/client/storage/openapi/db/mcp unconditionally.
const OPTIONAL_FACADE_CRATES: &[&str] = &[
    "svrkit-auth",
    "svrkit-client",
    "svrkit-storage",
    "svrkit-openapi",
    "svrkit-db-sqlite",
    "svrkit-db-postgres",
    "svrkit-mcp",
];

/// Optional features/deps that must not be enabled by `svrkit`'s `default = ["http", "host"]`.
const FORBIDDEN_DEFAULT_FACADE_TARGETS: &[&str] = &[
    "auth",
    "dep:svrkit-auth",
    "svrkit-auth",
    "svrkit-http/auth",
    "svrkit-http?/auth",
    "svrkit-testing/auth",
    "svrkit-testing?/auth",
    "client",
    "ai-client",
    "client-router",
    "dep:svrkit-client",
    "svrkit-client",
    "storage",
    "s3-presign",
    "dep:svrkit-storage",
    "svrkit-storage",
    "openapi",
    "openapi-utoipa",
    "openapi-schemars",
    "openapi-scalar",
    "dep:svrkit-openapi",
    "svrkit-openapi",
    "db-sqlite",
    "dep:svrkit-db-sqlite",
    "svrkit-db-sqlite",
    "db-postgres",
    "dep:svrkit-db-postgres",
    "svrkit-db-postgres",
    "mcp",
    "dep:svrkit-mcp",
    "svrkit-mcp",
    "telemetry",
    "telemetry-tracing",
    "rustls-ring",
    "svrkit-host/telemetry",
    "svrkit-host/telemetry-tracing",
    "svrkit-host/rustls-ring",
];

/// Required WP-7 executable examples registered in Cargo metadata.
pub const REQUIRED_EXAMPLES: &[&str] = &["minimal", "modular-fcis-api", "streaming-sse"];

/// Required integration test targets registered on the root `svrkit` package.
const REQUIRED_ROOT_TESTS: &[&str] = &["integration", "compatibility"];

#[derive(Debug, Deserialize)]
pub struct CargoMetadata {
    pub packages: Vec<Package>,
    pub workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, Deserialize)]
pub struct Dependency {
    pub name: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Deserialize)]
pub struct Target {
    pub name: String,
    #[serde(default)]
    pub kind: Vec<String>,
}

impl Dependency {
    /// Returns `true` for normal `[dependencies]` (`kind: null`), ignoring `dev` and `build`.
    pub fn is_normal(&self) -> bool {
        self.kind.is_none()
    }
}

impl Target {
    pub fn has_kind(&self, kind: &str) -> bool {
        self.kind.iter().any(|k| k == kind)
    }
}

impl CargoMetadata {
    pub fn workspace_packages(&self) -> Vec<&Package> {
        let member_ids: BTreeSet<&str> =
            self.workspace_members.iter().map(String::as_str).collect();
        self.packages
            .iter()
            .filter(|pkg| member_ids.contains(pkg.id.as_str()))
            .collect()
    }

    pub fn workspace_package(&self, name: &str) -> Result<&Package, String> {
        self.workspace_packages()
            .into_iter()
            .find(|pkg| pkg.name == name)
            .ok_or_else(|| format!("workspace package `{name}` not found in cargo metadata"))
    }

    /// Returns `(package_name, example_name)` pairs for every example target in the workspace.
    pub fn workspace_examples(&self) -> Vec<(String, String)> {
        let mut examples = Vec::new();
        for pkg in self.workspace_packages() {
            for target in &pkg.targets {
                if target.has_kind("example") {
                    examples.push((pkg.name.clone(), target.name.clone()));
                }
            }
        }
        examples.sort();
        examples
    }
}

pub fn verify_workspace_dag(metadata: &CargoMetadata) -> Result<(), String> {
    let ws_pkgs = metadata.workspace_packages();
    let ws_names: BTreeSet<&str> = ws_pkgs.iter().map(|p| p.name.as_str()).collect();
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for pkg in ws_pkgs {
        let allowed = allowed_edges_for(&pkg.name).ok_or_else(|| {
            format!(
                "workspace crate `{}` is not registered in SK-AR-01 ALLOWED_WORKSPACE_EDGES",
                pkg.name
            )
        })?;

        if pkg.name == "svrkit"
            && feature_enables_any(&pkg.features, "default", FORBIDDEN_DEFAULT_FACADE_TARGETS)
        {
            return Err(
                "root facade `svrkit` default feature must not enable auth/client/storage/openapi/db/mcp/telemetry/tls"
                    .to_owned(),
            );
        }

        let mut direct_ws_deps = Vec::new();
        for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
            if pkg.name == "svrkit" && !ws_names.contains(dep.name.as_str()) {
                return Err(format!(
                    "root facade `svrkit` must only aggregate workspace crates in normal [dependencies], found external `{}`",
                    dep.name
                ));
            }

            if !ws_names.contains(dep.name.as_str()) {
                continue;
            }

            if dep.name == "svrkit-host" && ADAPTERS_FORBIDDEN_HOST.contains(&pkg.name.as_str()) {
                return Err(format!(
                    "SK-AR-01 violation: adapter/layer crate `{}` must not depend on `svrkit-host`",
                    pkg.name
                ));
            }

            if !allowed.contains(&dep.name.as_str()) {
                return Err(format!(
                    "SK-AR-01 violation: disallowed direct workspace edge `{}` -> `{}` (allowed: {allowed:?})",
                    pkg.name, dep.name
                ));
            }

            if pkg.name == "svrkit"
                && OPTIONAL_FACADE_CRATES.contains(&dep.name.as_str())
                && !dep.optional
            {
                return Err(format!(
                    "root facade `svrkit` must keep `{}` optional so default `http+host` stays isolated",
                    dep.name
                ));
            }

            if pkg.name == "svrkit-http" && dep.name == "svrkit-auth" {
                verify_http_auth_feature_gating(pkg, dep)?;
            }

            direct_ws_deps.push(dep.name.clone());
        }

        graph.insert(pkg.name.clone(), direct_ws_deps);
    }

    detect_cycles(&graph)
}

pub fn verify_required_targets(metadata: &CargoMetadata) -> Result<(), String> {
    let root = metadata.workspace_package("svrkit")?;
    let root_tests: BTreeSet<&str> = root
        .targets
        .iter()
        .filter(|t| t.has_kind("test"))
        .map(|t| t.name.as_str())
        .collect();
    for &required in REQUIRED_ROOT_TESTS {
        if !root_tests.contains(required) {
            return Err(format!(
                "missing required Cargo integration test target `{required}` on root package `svrkit`"
            ));
        }
    }

    let examples: BTreeSet<String> = metadata
        .workspace_examples()
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    for &required in REQUIRED_EXAMPLES {
        if !examples.contains(required) {
            return Err(format!(
                "missing required Cargo example target `{required}` in workspace metadata"
            ));
        }
    }
    Ok(())
}

fn verify_http_auth_feature_gating(pkg: &Package, dep: &Dependency) -> Result<(), String> {
    if !dep.optional {
        return Err(
            "SK-AR-01 violation: `svrkit-http` may only depend on `svrkit-auth` as an optional dependency behind an explicit `auth` feature"
                .to_owned(),
        );
    }
    if !feature_enables_any(&pkg.features, "auth", &["dep:svrkit-auth", "svrkit-auth"]) {
        return Err(
            "SK-AR-01 violation: `svrkit-http` depends on `svrkit-auth` without an explicit `auth` feature enabling it"
                .to_owned(),
        );
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &["auth", "dep:svrkit-auth", "svrkit-auth"],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-http` default features must not enable `auth` / `svrkit-auth`"
                .to_owned(),
        );
    }
    Ok(())
}

pub fn verify_pure_core_deps(metadata: &CargoMetadata) -> Result<(), String> {
    for pkg in metadata.workspace_packages() {
        if !PURE_CORE_CRATES.contains(&pkg.name.as_str()) {
            continue;
        }
        for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
            if FORBIDDEN_PURE_DEPS.contains(&dep.name.as_str()) {
                return Err(format!(
                    "SK-AR-02 violation: pure crate `{}` declares forbidden normal dependency `{}`",
                    pkg.name, dep.name
                ));
            }
        }
    }
    Ok(())
}

fn allowed_edges_for(pkg_name: &str) -> Option<&'static [&'static str]> {
    ALLOWED_WORKSPACE_EDGES
        .iter()
        .find_map(|&(name, allowed)| (name == pkg_name).then_some(allowed))
}

fn feature_enables_any(
    features: &BTreeMap<String, Vec<String>>,
    start: &str,
    targets: &[&str],
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(feat) = stack.pop() {
        if !visited.insert(feat) {
            continue;
        }
        let Some(entries) = features.get(feat) else {
            continue;
        };
        for entry in entries {
            if targets.contains(&entry.as_str()) {
                return true;
            }
            if features.contains_key(entry.as_str()) {
                stack.push(entry.as_str());
            }
        }
    }
    false
}

pub fn detect_cycles(graph: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Visiting,
        Visited,
    }

    fn dfs(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        states: &mut BTreeMap<String, State>,
        stack: &mut Vec<String>,
    ) -> Result<(), String> {
        states.insert(node.to_owned(), State::Visiting);
        stack.push(node.to_owned());
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                match states.get(next.as_str()) {
                    Some(State::Visiting) => {
                        let start = stack.iter().position(|n| n == next).unwrap_or(0);
                        let mut cycle = stack[start..].to_vec();
                        cycle.push(next.clone());
                        return Err(format!(
                            "SK-AR-01 violation: workspace dependency cycle detected: {}",
                            cycle.join(" -> ")
                        ));
                    }
                    Some(State::Visited) => {}
                    None => dfs(next, graph, states, stack)?,
                }
            }
        }
        stack.pop();
        states.insert(node.to_owned(), State::Visited);
        Ok(())
    }

    let mut states = BTreeMap::new();
    let mut stack = Vec::new();
    for node in graph.keys() {
        if !states.contains_key(node) {
            dfs(node, graph, &mut states, &mut stack)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_meta(json: &str) -> CargoMetadata {
        serde_json::from_str(json).expect("valid cargo metadata fixture")
    }

    #[test]
    fn dag_cycle_detector_accepts_acyclic_and_rejects_cycles() {
        let acyclic = BTreeMap::from([
            ("svrkit-core".to_owned(), vec![]),
            ("svrkit-runtime".to_owned(), vec!["svrkit-core".to_owned()]),
            (
                "svrkit-http".to_owned(),
                vec!["svrkit-core".to_owned(), "svrkit-runtime".to_owned()],
            ),
        ]);
        assert!(detect_cycles(&acyclic).is_ok());

        let cyclic = BTreeMap::from([
            ("a".to_owned(), vec!["b".to_owned()]),
            ("b".to_owned(), vec!["c".to_owned()]),
            ("c".to_owned(), vec!["a".to_owned()]),
        ]);
        let err = detect_cycles(&cyclic).expect_err("must detect cycle");
        assert!(err.contains("cycle detected"));
    }

    #[test]
    fn pure_core_and_dag_ignore_dev_deps_but_enforce_normal_deps() {
        let meta = parse_meta(
            r#"{
                "workspace_members": ["id-core", "id-auth"],
                "packages": [
                    {
                        "id": "id-core",
                        "name": "svrkit-core",
                        "dependencies": [
                            { "name": "tokio", "kind": "dev" },
                            { "name": "serde", "kind": null }
                        ]
                    },
                    {
                        "id": "id-auth",
                        "name": "svrkit-auth",
                        "dependencies": [
                            { "name": "svrkit-core", "kind": null },
                            { "name": "svrkit-host", "kind": "dev" }
                        ]
                    }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&meta).is_ok());
        assert!(verify_pure_core_deps(&meta).is_ok());

        let bad_pure = parse_meta(
            r#"{
                "workspace_members": ["id-core"],
                "packages": [{
                    "id": "id-core",
                    "name": "svrkit-core",
                    "dependencies": [{ "name": "tokio", "kind": null }]
                }]
            }"#,
        );
        assert!(verify_pure_core_deps(&bad_pure).is_err());

        let bad_adapter = parse_meta(
            r#"{
                "workspace_members": ["id-client", "id-host"],
                "packages": [
                    {
                        "id": "id-client",
                        "name": "svrkit-client",
                        "dependencies": [{ "name": "svrkit-host", "kind": null }]
                    },
                    { "id": "id-host", "name": "svrkit-host", "dependencies": [] }
                ]
            }"#,
        );
        let err = verify_workspace_dag(&bad_adapter).expect_err("adapter must not depend on host");
        assert!(err.contains("svrkit-host"));
    }

    #[test]
    fn http_may_depend_on_auth_only_behind_explicit_non_default_auth_feature() {
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-core", "id-auth", "id-http"],
                "packages": [
                    { "id": "id-core", "name": "svrkit-core", "dependencies": [] },
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [{ "name": "svrkit-core" }] },
                    {
                        "id": "id-http",
                        "name": "svrkit-http",
                        "features": { "default": [], "auth": ["dep:svrkit-auth"] },
                        "dependencies": [
                            { "name": "svrkit-core" },
                            { "name": "svrkit-auth", "optional": true }
                        ]
                    }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&valid).is_ok());

        for bad in [
            r#"{
                "workspace_members": ["id-auth", "id-http"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-http",
                        "name": "svrkit-http",
                        "features": { "auth": ["dep:svrkit-auth"] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": false }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-auth", "id-http"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-http",
                        "name": "svrkit-http",
                        "features": { "default": ["auth"], "auth": ["dep:svrkit-auth"] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": true }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-auth", "id-http"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-http",
                        "name": "svrkit-http",
                        "features": { "default": [] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": true }]
                    }
                ]
            }"#,
        ] {
            assert!(verify_workspace_dag(&parse_meta(bad)).is_err());
        }
    }

    #[test]
    fn root_facade_default_feature_rejects_optional_adapters_and_tls() {
        for bad in [
            r#"{
                "workspace_members": ["id-root", "id-auth"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-root",
                        "name": "svrkit",
                        "features": { "default": ["auth"], "auth": ["dep:svrkit-auth"] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": true }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-root", "id-openapi"],
                "packages": [
                    { "id": "id-openapi", "name": "svrkit-openapi", "dependencies": [] },
                    {
                        "id": "id-root",
                        "name": "svrkit",
                        "features": { "default": [] },
                        "dependencies": [{ "name": "svrkit-openapi", "optional": false }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": { "default": ["telemetry"], "telemetry": ["svrkit-host/telemetry"] },
                    "dependencies": []
                }]
            }"#,
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "dependencies": [{ "name": "serde", "kind": null }]
                }]
            }"#,
        ] {
            assert!(verify_workspace_dag(&parse_meta(bad)).is_err());
        }
    }

    #[test]
    fn required_targets_check_validates_examples_and_contract_suites() {
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "targets": [
                        { "name": "integration", "kind": ["test"] },
                        { "name": "compatibility", "kind": ["test"] },
                        { "name": "minimal", "kind": ["example"] },
                        { "name": "modular-fcis-api", "kind": ["example"] },
                        { "name": "streaming-sse", "kind": ["example"] }
                    ]
                }]
            }"#,
        );
        assert!(verify_required_targets(&valid).is_ok());

        let missing_example = parse_meta(
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "targets": [
                        { "name": "integration", "kind": ["test"] },
                        { "name": "compatibility", "kind": ["test"] },
                        { "name": "minimal", "kind": ["example"] }
                    ]
                }]
            }"#,
        );
        let err =
            verify_required_targets(&missing_example).expect_err("missing examples must fail");
        assert!(err.contains("modular-fcis-api"));
    }
}
