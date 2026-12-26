//! `SK-AR-01` & `SK-AR-02` workspace DAG, normal-dependency, feature-gating, and target checks
//! backed by minimal serde deserialization of `cargo metadata --no-deps --format-version 1`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// Allowed direct workspace dependency edges (`package -> &[allowed_workspace_deps]`).
const ALLOWED_WORKSPACE_EDGES: &[(&str, &[&str])] = &[
    ("svrkit-core", &[]),
    ("svrkit-auth", &["svrkit-core"]),
    ("svrkit-config", &["svrkit-core"]),
    ("svrkit-runtime", &["svrkit-core"]),
    (
        "svrkit-ledger",
        &["svrkit-core", "svrkit-sqlite", "svrkit-postgres"],
    ),
    (
        "svrkit-payment",
        &["svrkit-core", "svrkit-sqlite", "svrkit-postgres"],
    ),
    (
        "svrkit-workflow",
        &["svrkit-core", "svrkit-sqlite", "svrkit-postgres"],
    ),
    ("svrkit-http", &["svrkit-core"]),
    (
        "svrkit-axum",
        &[
            "svrkit-core",
            "svrkit-http",
            "svrkit-runtime",
            "svrkit-auth",
            "svrkit-iam",
        ],
    ),
    ("svrkit-server", &["svrkit-runtime", "svrkit-config"]),
    (
        "svrkit-testing",
        &["svrkit-axum", "svrkit-http", "svrkit-runtime"],
    ),
    (
        "svrkit-http-client",
        &["svrkit-core", "svrkit-http", "svrkit-runtime"],
    ),
    (
        "svrkit-notify",
        &[
            "svrkit-core",
            "svrkit-http",
            "svrkit-http-client",
            "svrkit-runtime",
        ],
    ),
    (
        "svrkit-llm",
        &[
            "svrkit-core",
            "svrkit-http",
            "svrkit-http-client",
            "svrkit-runtime",
        ],
    ),
    (
        "svrkit-object-store",
        &["svrkit-core", "svrkit-runtime", "svrkit-http-client"],
    ),
    ("svrkit-openapi", &["svrkit-core"]),
    (
        "svrkit-sqlite",
        &["svrkit-core", "svrkit-runtime", "svrkit-auth", "svrkit-iam"],
    ),
    (
        "svrkit-postgres",
        &["svrkit-core", "svrkit-runtime", "svrkit-auth", "svrkit-iam"],
    ),
    ("svrkit-iam", &["svrkit-core", "svrkit-auth"]),
    (
        "svrkit-mcp-gateway",
        &["svrkit-core", "svrkit-axum", "svrkit-http"],
    ),
    (
        "svrkit",
        &[
            "svrkit-core",
            "svrkit-auth",
            "svrkit-config",
            "svrkit-runtime",
            "svrkit-http",
            "svrkit-axum",
            "svrkit-server",
            "svrkit-testing",
            "svrkit-http-client",
            "svrkit-iam",
            "svrkit-llm",
            "svrkit-object-store",
            "svrkit-openapi",
            "svrkit-sqlite",
            "svrkit-postgres",
            "svrkit-mcp-gateway",
            "svrkit-ledger",
            "svrkit-notify",
            "svrkit-payment",
            "svrkit-workflow",
        ],
    ),
    ("svrkit-compat", &[]),
    ("xtask", &[]),
];

/// Pure L0/L1/L2 crates whose entire normal dependency set is audited under `SK-AR-02`.
const PURE_CORE_CRATES: &[&str] = &["svrkit-core", "svrkit-auth", "svrkit-http", "svrkit-iam"];

/// Explicitly permitted cross-group / transitional edges during the S3–S5 role-tier migration
/// (`kernel < infra < mech < host`). Transitional `infra -> mech` edges are drained to empty in S5.
const ALLOWED_CROSS_GROUP_SAME_TIER_EDGES: &[(&str, &str)] = &[
    ("svrkit-object-store", "svrkit-http-client"),
    ("svrkit-axum", "svrkit-auth"),
    ("svrkit-axum", "svrkit-iam"),
    ("svrkit-sqlite", "svrkit-auth"),
    ("svrkit-sqlite", "svrkit-iam"),
    ("svrkit-postgres", "svrkit-auth"),
    ("svrkit-postgres", "svrkit-iam"),
    ("svrkit-iam", "svrkit-auth"),
];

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
    "rustls",
    "tracing-subscriber",
    "oauth2",
    "getrandom",
    "rand",
];

/// Database adapter crates that must never normal-depend on HTTP layers or clients.
const DB_ADAPTER_CRATES: &[&str] = &["svrkit-sqlite", "svrkit-postgres"];

const FORBIDDEN_DB_HTTP_DEPS: &[&str] = &[
    "svrkit-http",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "axum",
    "reqwest",
];

/// Legacy 0.2 feature names removed in 0.3 that must never reappear on `svrkit` or `svrkit-server`
/// (matched by exact feature key; `http` is intentionally retained as the pure protocol feature).
pub const FORBIDDEN_LEGACY_FEATURES: &[&str] = &[
    "ai-client",
    "telemetry-tracing",
    "host",
    "client",
    "client-router",
    "storage",
    "db-postgres",
    "db-sqlite",
    "mcp",
    "test-support",
];

/// Optional features/deps that must not be enabled by `svrkit`'s `default = ["server"]`.
const FORBIDDEN_DEFAULT_FACADE_TARGETS: &[&str] = &[
    "auth",
    "dep:svrkit-auth",
    "svrkit-auth",
    "svrkit-axum/auth",
    "svrkit-axum?/auth",
    "svrkit-testing/auth",
    "svrkit-testing?/auth",
    "testing",
    "dep:svrkit-testing",
    "svrkit-testing",
    "http-client",
    "http-client-router",
    "dep:svrkit-http-client",
    "svrkit-http-client",
    "llm",
    "dep:svrkit-llm",
    "svrkit-llm",
    "object-store",
    "s3-presign",
    "dep:svrkit-object-store",
    "svrkit-object-store",
    "openapi",
    "openapi-export",
    "openapi-axum",
    "openapi-utoipa",
    "openapi-schemars",
    "openapi-scalar",
    "svrkit-openapi/fs",
    "dep:svrkit-openapi",
    "svrkit-openapi",
    "sqlite",
    "dep:svrkit-sqlite",
    "svrkit-sqlite",
    "postgres",
    "dep:svrkit-postgres",
    "svrkit-postgres",
    "mcp-gateway",
    "dep:svrkit-mcp-gateway",
    "svrkit-mcp-gateway",
    "telemetry",
    "svrkit-server/telemetry",
    "rustls-ring",
    "svrkit-server/rustls-ring",
    "dotenv",
    "toml",
    "svrkit-config/dotenv",
    "svrkit-config/toml",
    "iam",
    "iam-access",
    "iam-identity",
    "iam-password",
    "iam-oidc",
    "dep:svrkit-iam",
    "svrkit-iam",
    "svrkit-iam/access",
    "svrkit-iam/identity",
    "svrkit-iam/password",
    "svrkit-axum/iam",
    "svrkit-axum/iam-access",
    "svrkit-axum/iam-identity",
    "svrkit-axum?/iam-access",
    "svrkit-axum?/iam-identity",
    "svrkit-sqlite/iam",
    "svrkit-sqlite/iam-identity",
    "svrkit-sqlite/iam-access",
    "svrkit-sqlite?/iam",
    "svrkit-sqlite?/iam-identity",
    "svrkit-sqlite?/iam-access",
    "svrkit-postgres/iam",
    "svrkit-postgres/iam-identity",
    "svrkit-postgres/iam-access",
    "svrkit-postgres?/iam-identity",
    "svrkit-postgres?/iam-access",
    "svrkit-http-client/oidc",
    "notify",
    "notify-http",
    "dep:svrkit-notify",
    "svrkit-notify",
    "svrkit-notify/http",
    "ledger",
    "dep:svrkit-ledger",
    "svrkit-ledger",
    "svrkit-ledger/sqlite",
    "svrkit-ledger?/sqlite",
    "svrkit-ledger/postgres",
    "svrkit-ledger?/postgres",
    "payment",
    "dep:svrkit-payment",
    "svrkit-payment",
    "svrkit-payment/sqlite",
    "svrkit-payment?/sqlite",
    "svrkit-payment/postgres",
    "svrkit-payment?/postgres",
    "workflow",
    "dep:svrkit-workflow",
    "svrkit-workflow",
    "svrkit-workflow/sqlite",
    "svrkit-workflow?/sqlite",
    "svrkit-workflow/postgres",
    "svrkit-workflow?/postgres",
    "svrkit-sqlite/workflow",
    "svrkit-sqlite?/workflow",
    "svrkit-postgres/workflow",
    "svrkit-postgres?/workflow",
    "money",
    "svrkit-core/money",
    "outbox",
    "svrkit-core/outbox",
    "svrkit-runtime/outbox",
    "svrkit-sqlite/outbox",
    "svrkit-sqlite?/outbox",
    "svrkit-postgres/outbox",
    "svrkit-postgres?/outbox",
];

const ROOT_IAM_EXACT_FEATURES: &[(&str, &[&str])] = &[
    (
        "iam-access",
        &[
            "dep:svrkit-iam",
            "svrkit-iam/access",
            "svrkit-axum?/iam-access",
            "svrkit-postgres?/iam-access",
            "svrkit-sqlite?/iam-access",
        ],
    ),
    (
        "iam-identity",
        &[
            "dep:svrkit-iam",
            "svrkit-iam/identity",
            "svrkit-axum?/iam-identity",
            "svrkit-postgres?/iam-identity",
            "svrkit-sqlite?/iam-identity",
        ],
    ),
    ("iam", &["iam-access", "iam-identity"]),
    ("iam-password", &["dep:svrkit-iam", "svrkit-iam/password"]),
    (
        "iam-oidc",
        &["iam-identity", "http-client", "svrkit-http-client/oidc"],
    ),
];

const IAM_EXACT_FEATURES: &[(&str, &[&str])] = &[
    ("default", &[]),
    ("access", &["dep:svrkit-core"]),
    ("identity", &["dep:svrkit-auth", "dep:svrkit-core"]),
    ("password", &["dep:argon2", "dep:svrkit-core"]),
];

/// Required executable examples registered in Cargo metadata.
pub const REQUIRED_EXAMPLES: &[&str] = &["minimal", "modular-fcis-api", "streaming-sse"];

/// Required integration test targets registered on the root `svrkit` package.
const REQUIRED_ROOT_TESTS: &[&str] = &["integration", "iam_contracts"];

#[derive(Debug, Clone, Deserialize)]
pub struct CargoMetadata {
    pub packages: Vec<Package>,
    pub workspace_members: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub manifest_path: PathBuf,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Dependency {
    pub name: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub uses_default_features: Option<bool>,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Target {
    pub name: String,
    #[serde(default)]
    pub kind: Vec<String>,
    #[serde(default)]
    pub src_path: PathBuf,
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
    let mut pkg_tiers: BTreeMap<&str, (u8, &'static str)> = BTreeMap::new();
    for pkg in &ws_pkgs {
        if let Some(tier) = crate_directory_tier(&pkg.manifest_path)? {
            pkg_tiers.insert(pkg.name.as_str(), tier);
        }
    }
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for pkg in ws_pkgs {
        let allowed = allowed_edges_for(&pkg.name).ok_or_else(|| {
            format!(
                "workspace crate `{}` is not registered in SK-AR-01 ALLOWED_WORKSPACE_EDGES",
                pkg.name
            )
        })?;

        let mut direct_ws_deps = Vec::new();
        for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
            if pkg.name == "svrkit" && !ws_names.contains(dep.name.as_str()) {
                return Err(format!(
                    "root facade `svrkit` must only aggregate workspace crates in normal [dependencies], found external `{}`",
                    dep.name
                ));
            }

            if DB_ADAPTER_CRATES.contains(&pkg.name.as_str())
                && FORBIDDEN_DB_HTTP_DEPS.contains(&dep.name.as_str())
            {
                return Err(format!(
                    "SK-AR-01 violation: database adapter `{}` must not normal-depend on HTTP/client crate `{}`",
                    pkg.name, dep.name
                ));
            }

            if !ws_names.contains(dep.name.as_str()) {
                continue;
            }

            if dep.name == "svrkit-server" && pkg.name != "svrkit" {
                return Err(format!(
                    "SK-AR-01 violation: workspace crate `{}` must not normal-depend on `svrkit-server` (only root `svrkit` may)",
                    pkg.name
                ));
            }

            if let (Some(&from_tier), Some(&to_tier)) = (
                pkg_tiers.get(pkg.name.as_str()),
                pkg_tiers.get(dep.name.as_str()),
            ) {
                verify_directory_tier_edge(&pkg.name, from_tier, &dep.name, to_tier)?;
            }

            if !allowed.contains(&dep.name.as_str()) {
                return Err(format!(
                    "SK-AR-01 violation: disallowed direct workspace edge `{}` -> `{}` (allowed: {allowed:?})",
                    pkg.name, dep.name
                ));
            }

            if pkg.name == "svrkit"
                && !matches!(
                    dep.name.as_str(),
                    "svrkit-core" | "svrkit-config" | "svrkit-runtime"
                )
                && !dep.optional
            {
                return Err(format!(
                    "root facade `svrkit` must keep `{}` optional so `--no-default-features` and default `server` stay isolated",
                    dep.name
                ));
            }

            if pkg.name == "svrkit-axum" && dep.name == "svrkit-auth" {
                verify_axum_auth_feature_gating(pkg, dep)?;
            }

            if pkg.name == "svrkit-axum" && dep.name == "svrkit-iam" {
                verify_axum_iam_feature_gating(pkg, dep)?;
            }

            direct_ws_deps.push(dep.name.clone());
        }

        match pkg.name.as_str() {
            "svrkit" => verify_root_facade_features(pkg)?,
            "svrkit-server" => verify_server_features(pkg)?,
            "svrkit-testing" => verify_testing_features(pkg)?,
            "svrkit-openapi" => verify_openapi_features(pkg)?,
            "svrkit-http-client" => verify_http_client_features(pkg)?,
            "svrkit-notify" => verify_notify_features(pkg)?,
            "svrkit-ledger" | "svrkit-payment" | "svrkit-workflow" => verify_ext_sql_features(pkg)?,
            "svrkit-iam" => verify_iam_features(pkg)?,
            "svrkit-object-store" => verify_object_store_features(pkg)?,
            "svrkit-sqlite" => verify_sqlite_features(pkg)?,
            "svrkit-postgres" => verify_postgres_features(pkg)?,
            _ => {}
        }

        graph.insert(pkg.name.clone(), direct_ws_deps);
    }

    detect_cycles(&graph)
}

/// Maps `crates/<role>/<pkg>/Cargo.toml` to `(tier, role)` under the role-tier partial order:
/// `L0 kernel < L1 infra < L2 mech < L3 host`.
pub fn crate_directory_tier(manifest_path: &Path) -> Result<Option<(u8, &'static str)>, String> {
    if manifest_path.as_os_str().is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = manifest_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let Some(crates_idx) = parts.iter().position(|&seg| seg == "crates") else {
        return Ok(None);
    };
    let Some(&group) = parts.get(crates_idx + 1) else {
        return Err(format!(
            "SK-AR-01 violation: malformed crate manifest path `{}`",
            manifest_path.display()
        ));
    };
    match group {
        "kernel" => Ok(Some((0, "kernel"))),
        "infra" => Ok(Some((1, "infra"))),
        "mech" => Ok(Some((2, "mech"))),
        "host" => Ok(Some((3, "host"))),
        other => Err(format!(
            "SK-AR-01 violation: unrecognized crate directory group `{other}` in `{}` (expected kernel/infra/mech/host)",
            manifest_path.display()
        )),
    }
}

fn verify_directory_tier_edge(
    from_pkg: &str,
    (from_tier, from_group): (u8, &str),
    to_pkg: &str,
    (to_tier, to_group): (u8, &str),
) -> Result<(), String> {
    if to_tier < from_tier {
        return Ok(());
    }
    if from_group == to_group && matches!(from_group, "kernel") {
        return Ok(());
    }
    if ALLOWED_CROSS_GROUP_SAME_TIER_EDGES.contains(&(from_pkg, to_pkg)) {
        return Ok(());
    }
    Err(format!(
        "SK-AR-01 directory-tier violation: `{from_pkg}` (L{from_tier} `{from_group}`) must not normal-depend on `{to_pkg}` (L{to_tier} `{to_group}`)"
    ))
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

    let compat = metadata.workspace_package("svrkit-compat")?;
    let compat_tests: BTreeSet<&str> = compat
        .targets
        .iter()
        .filter(|t| t.has_kind("test"))
        .map(|t| t.name.as_str())
        .collect();
    if !compat_tests.contains("compatibility") {
        return Err(
            "missing required Cargo integration test target `compatibility` on `svrkit-compat`"
                .to_owned(),
        );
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

fn verify_no_legacy_features(pkg: &Package) -> Result<(), String> {
    for &legacy in FORBIDDEN_LEGACY_FEATURES {
        if pkg.features.contains_key(legacy) {
            return Err(format!(
                "`{}` must not declare removed 0.2 feature `{legacy}`",
                pkg.name
            ));
        }
    }
    Ok(())
}

fn verify_root_facade_features(pkg: &Package) -> Result<(), String> {
    verify_no_legacy_features(pkg)?;

    if let Some(default_entries) = pkg.features.get("default")
        && default_entries.as_slice() != ["server"]
    {
        return Err(format!(
            "root facade `svrkit` `default` feature must be exactly `[\"server\"]` (indirectly enabling axum/http/runtime), found {default_entries:?}"
        ));
    }

    if feature_enables_any(&pkg.features, "default", FORBIDDEN_DEFAULT_FACADE_TARGETS) {
        return Err(
            "root facade `svrkit` default feature must not enable auth/testing/client/llm/storage/openapi/db/mcp/telemetry/tls/config-parsers"
                .to_owned(),
        );
    }

    if feature_enables_any(
        &pkg.features,
        "testing",
        &["server", "dep:svrkit-server", "svrkit-server"],
    ) {
        return Err(
            "SK-AR-01 violation: root feature `testing` must not enable `server` / `svrkit-server`"
                .to_owned(),
        );
    }

    if feature_enables_any(
        &pkg.features,
        "telemetry",
        &["rustls-ring", "svrkit-server/rustls-ring"],
    ) {
        return Err(
            "root feature `telemetry` must remain independent from `rustls-ring`".to_owned(),
        );
    }

    if feature_enables_any(
        &pkg.features,
        "rustls-ring",
        &["telemetry", "svrkit-server/telemetry"],
    ) {
        return Err(
            "root feature `rustls-ring` must remain independent from `telemetry`".to_owned(),
        );
    }

    for client_feat in ["http-client", "http-client-router"] {
        if feature_enables_any(
            &pkg.features,
            client_feat,
            &["llm", "dep:svrkit-llm", "svrkit-llm"],
        ) {
            return Err(format!(
                "root feature `{client_feat}` must not enable `llm` / `svrkit-llm`"
            ));
        }
    }

    for non_oidc_feat in ["http-client", "http-client-router", "llm"] {
        if feature_enables_any(
            &pkg.features,
            non_oidc_feat,
            &[
                "iam-oidc",
                "svrkit-http-client/oidc",
                "oidc",
                "dep:oauth2",
                "oauth2",
            ],
        ) {
            return Err(format!(
                "root feature `{non_oidc_feat}` must not enable `oidc` / `oauth2`"
            ));
        }
    }

    if feature_enables_any(
        &pkg.features,
        "http",
        &[
            "runtime",
            "axum",
            "server",
            "dep:svrkit-axum",
            "dep:svrkit-server",
            "svrkit-runtime/tokio",
        ],
    ) {
        return Err(
            "root feature `http` must stay a pure synchronous protocol subset without runtime/axum/server"
                .to_owned(),
        );
    }

    for db_feat in ["sqlite", "postgres"] {
        if feature_enables_any(
            &pkg.features,
            db_feat,
            &[
                "http",
                "axum",
                "server",
                "dep:svrkit-http",
                "dep:svrkit-axum",
                "dep:svrkit-server",
            ],
        ) {
            return Err(format!(
                "root database feature `{db_feat}` must not enable HTTP features (`http`/`axum`/`server`)"
            ));
        }
    }

    for (ext_feat, crate_name) in [
        ("workflow", "svrkit-workflow"),
        ("ledger", "svrkit-ledger"),
        ("payment", "svrkit-payment"),
    ] {
        let sqlite_target = format!("{crate_name}/sqlite");
        let postgres_target = format!("{crate_name}/postgres");
        if feature_enables_any(
            &pkg.features,
            ext_feat,
            &[
                "sqlite",
                "postgres",
                "dep:svrkit-sqlite",
                "svrkit-sqlite",
                "dep:svrkit-postgres",
                "svrkit-postgres",
                sqlite_target.as_str(),
                postgres_target.as_str(),
            ],
        ) {
            return Err(format!(
                "root feature `{ext_feat}` must stay zero-Tokio without unconditionally enabling sqlite/postgres"
            ));
        }
    }

    require_exact_features(pkg, ROOT_IAM_EXACT_FEATURES)
}

fn verify_server_features(pkg: &Package) -> Result<(), String> {
    verify_no_legacy_features(pkg)?;

    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "telemetry",
            "rustls-ring",
            "dep:tracing-subscriber",
            "tracing-subscriber",
            "dep:rustls",
            "rustls",
            "dep:svrkit-config",
            "svrkit-config",
        ],
    ) {
        return Err(
            "`svrkit-server` default features must not enable `telemetry` or `rustls-ring`"
                .to_owned(),
        );
    }

    if feature_enables_any(
        &pkg.features,
        "telemetry",
        &["rustls-ring", "dep:rustls", "rustls"],
    ) {
        return Err(
            "`svrkit-server` feature `telemetry` must remain tracing-only without `rustls-ring`"
                .to_owned(),
        );
    }

    if feature_enables_any(
        &pkg.features,
        "rustls-ring",
        &["telemetry", "dep:tracing-subscriber", "tracing-subscriber"],
    ) {
        return Err(
            "`svrkit-server` feature `rustls-ring` must remain independent from `telemetry`"
                .to_owned(),
        );
    }

    for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
        if matches!(
            dep.name.as_str(),
            "rustls" | "tracing-subscriber" | "svrkit-config"
        ) && !dep.optional
        {
            return Err(format!(
                "`svrkit-server` must keep `{}` optional behind explicit features",
                dep.name
            ));
        }
    }

    Ok(())
}

fn verify_testing_features(pkg: &Package) -> Result<(), String> {
    if feature_enables_any(
        &pkg.features,
        "default",
        &["auth", "svrkit-axum/auth", "dep:svrkit-auth", "svrkit-auth"],
    ) {
        return Err("`svrkit-testing` default features must not enable `auth`".to_owned());
    }
    Ok(())
}

fn verify_openapi_features(pkg: &Package) -> Result<(), String> {
    for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
        if matches!(dep.name.as_str(), "axum" | "utoipa" | "schemars") && !dep.optional {
            return Err(format!(
                "`svrkit-openapi` must keep `{}` optional so `--no-default-features` stays zero-Tokio",
                dep.name
            ));
        }
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "fs",
            "axum",
            "utoipa",
            "schemars",
            "scalar",
            "dep:axum",
            "dep:utoipa",
            "dep:schemars",
        ],
    ) {
        return Err(
            "`svrkit-openapi` default features must not enable fs/axum/utoipa/schemars/scalar"
                .to_owned(),
        );
    }
    Ok(())
}

fn verify_http_client_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(pkg, &["axum", "tower", "http-body-util", "oauth2"])?;
    for dep in pkg
        .dependencies
        .iter()
        .filter(|d| d.is_normal() && d.name == "oauth2")
    {
        if dep.uses_default_features == Some(true) {
            return Err(
                "`svrkit-http-client` must keep `oauth2` with `default-features = false`"
                    .to_owned(),
            );
        }
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "router",
            "dep:axum",
            "axum",
            "dep:tower",
            "tower",
            "oidc",
            "dep:oauth2",
            "oauth2",
        ],
    ) {
        return Err(
            "`svrkit-http-client` default features must not enable `router` or `oidc`".to_owned(),
        );
    }
    if feature_enables_any(&pkg.features, "router", &["oidc", "dep:oauth2", "oauth2"]) {
        return Err(
            "`svrkit-http-client` feature `router` must not enable `oidc` / `oauth2`".to_owned(),
        );
    }
    require_exact_features(pkg, &[("oidc", &["dep:oauth2"])])
}

fn verify_notify_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(pkg, &["svrkit-http-client", "svrkit-runtime"])?;
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "http",
            "dep:svrkit-http-client",
            "svrkit-http-client",
            "dep:svrkit-runtime",
            "svrkit-runtime",
        ],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-notify` default features must not enable `http` / async runtime"
                .to_owned(),
        );
    }
    Ok(())
}

fn verify_ext_sql_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(
        pkg,
        &["svrkit-sqlite", "svrkit-postgres", "rusqlite", "sqlx"],
    )?;
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "sqlite",
            "postgres",
            "dep:svrkit-sqlite",
            "svrkit-sqlite",
            "dep:svrkit-postgres",
            "svrkit-postgres",
        ],
    ) {
        return Err(format!(
            "SK-AR-01 violation: `{}` default features must not enable `sqlite` / `postgres`",
            pkg.name
        ));
    }
    require_exact_features(
        pkg,
        &[
            ("default", &[]),
            ("sqlite", &["dep:svrkit-sqlite"]),
            ("postgres", &["dep:svrkit-postgres"]),
        ],
    )
}

fn verify_iam_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(pkg, &["svrkit-auth", "svrkit-core", "argon2", "secrecy"])?;
    for dep in pkg
        .dependencies
        .iter()
        .filter(|d| d.is_normal() && d.name == "argon2")
    {
        if dep.uses_default_features == Some(true)
            || dep
                .features
                .iter()
                .any(|f| matches!(f.as_str(), "getrandom" | "rand" | "std"))
        {
            return Err(
                "`svrkit-iam` must keep `argon2` with `default-features = false` and without implicit RNG (`getrandom`/`rand`/`std`)"
                    .to_owned(),
            );
        }
    }
    require_exact_features(pkg, IAM_EXACT_FEATURES)
}

fn require_optional_deps(pkg: &Package, names: &[&str]) -> Result<(), String> {
    for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
        if names.contains(&dep.name.as_str()) && !dep.optional {
            return Err(format!(
                "SK-AR-01 violation: `{}` must keep `{}` optional behind an explicit feature",
                pkg.name, dep.name
            ));
        }
    }
    Ok(())
}

fn require_exact_features(pkg: &Package, expected: &[(&str, &[&str])]) -> Result<(), String> {
    for &(feat, want) in expected {
        let actual = pkg
            .features
            .get(feat)
            .ok_or_else(|| format!("`{}` is missing required feature `{feat}`", pkg.name))?;
        let actual_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
        let want_set: BTreeSet<&str> = want.iter().copied().collect();
        if actual_set != want_set {
            return Err(format!(
                "`{}` feature `{feat}` must equal {want:?}, found {actual:?}",
                pkg.name
            ));
        }
    }
    Ok(())
}

fn verify_object_store_features(pkg: &Package) -> Result<(), String> {
    for dep in pkg.dependencies.iter().filter(|d| d.is_normal()) {
        if matches!(
            dep.name.as_str(),
            "tokio"
                | "reqwest"
                | "rustls"
                | "svrkit-http-client"
                | "svrkit-runtime"
                | "bytes"
                | "webpki-roots"
        ) && !dep.optional
        {
            return Err(format!(
                "`svrkit-object-store` must keep `{}` optional behind `backend` so `s3-presign` stays zero-Tokio",
                dep.name
            ));
        }
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "backend",
            "dep:tokio",
            "tokio",
            "dep:reqwest",
            "reqwest",
            "dep:rustls",
            "rustls",
            "dep:svrkit-http-client",
            "svrkit-http-client",
            "dep:svrkit-runtime",
            "svrkit-runtime",
        ],
    ) {
        return Err(
            "`svrkit-object-store` default features must not enable async `backend`".to_owned(),
        );
    }
    Ok(())
}

fn verify_axum_auth_feature_gating(pkg: &Package, dep: &Dependency) -> Result<(), String> {
    if !dep.optional {
        return Err(
            "SK-AR-01 violation: `svrkit-axum` may only depend on `svrkit-auth` as an optional dependency behind an explicit `auth` feature"
                .to_owned(),
        );
    }
    if !feature_enables_any(&pkg.features, "auth", &["dep:svrkit-auth", "svrkit-auth"]) {
        return Err(
            "SK-AR-01 violation: `svrkit-axum` depends on `svrkit-auth` without an explicit `auth` feature enabling it"
                .to_owned(),
        );
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &["auth", "dep:svrkit-auth", "svrkit-auth"],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-axum` default features must not enable `auth` / `svrkit-auth`"
                .to_owned(),
        );
    }
    Ok(())
}

fn verify_axum_iam_feature_gating(pkg: &Package, dep: &Dependency) -> Result<(), String> {
    if !dep.optional {
        return Err(
            "SK-AR-01 violation: `svrkit-axum` may only depend on `svrkit-iam` as an optional dependency behind explicit `iam-*` features"
                .to_owned(),
        );
    }
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "iam",
            "iam-access",
            "iam-identity",
            "dep:svrkit-iam",
            "svrkit-iam",
        ],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-axum` default features must not enable `iam` / `svrkit-iam`"
                .to_owned(),
        );
    }
    require_exact_features(
        pkg,
        &[
            ("iam-access", &["dep:svrkit-iam", "svrkit-iam/access"]),
            ("iam-identity", &["dep:svrkit-iam", "svrkit-iam/identity"]),
            ("iam", &["iam-access", "iam-identity"]),
        ],
    )
}

fn verify_sqlite_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(pkg, &["svrkit-auth", "svrkit-iam"])?;
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "iam",
            "iam-identity",
            "iam-access",
            "dep:svrkit-iam",
            "svrkit-iam",
            "dep:svrkit-auth",
            "svrkit-auth",
        ],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-sqlite` default features must not enable `iam`".to_owned(),
        );
    }
    if pkg.features.contains_key("iam")
        || pkg.features.contains_key("iam-identity")
        || pkg.features.contains_key("iam-access")
    {
        require_exact_features(
            pkg,
            &[
                (
                    "iam-identity",
                    &["dep:svrkit-auth", "dep:svrkit-iam", "svrkit-iam/identity"],
                ),
                ("iam-access", &["dep:svrkit-iam", "svrkit-iam/access"]),
                ("iam", &["iam-identity", "iam-access"]),
            ],
        )?;
    }
    Ok(())
}

fn verify_postgres_features(pkg: &Package) -> Result<(), String> {
    require_optional_deps(pkg, &["svrkit-auth", "svrkit-iam"])?;
    if feature_enables_any(
        &pkg.features,
        "default",
        &[
            "iam",
            "iam-identity",
            "iam-access",
            "dep:svrkit-iam",
            "svrkit-iam",
            "dep:svrkit-auth",
            "svrkit-auth",
        ],
    ) {
        return Err(
            "SK-AR-01 violation: `svrkit-postgres` default features must not enable `iam`"
                .to_owned(),
        );
    }
    if pkg.features.contains_key("iam")
        || pkg.features.contains_key("iam-identity")
        || pkg.features.contains_key("iam-access")
    {
        require_exact_features(
            pkg,
            &[
                (
                    "iam-identity",
                    &["dep:svrkit-auth", "dep:svrkit-iam", "svrkit-iam/identity"],
                ),
                ("iam-access", &["dep:svrkit-iam", "svrkit-iam/access"]),
                ("iam", &["iam-identity", "iam-access"]),
            ],
        )?;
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
                        let mut cycle = stack.get(start..).unwrap_or_default().to_vec();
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
            ("svrkit-http".to_owned(), vec!["svrkit-core".to_owned()]),
            ("svrkit-runtime".to_owned(), vec![]),
            (
                "svrkit-axum".to_owned(),
                vec![
                    "svrkit-core".to_owned(),
                    "svrkit-http".to_owned(),
                    "svrkit-runtime".to_owned(),
                ],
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
    fn pure_core_crates_include_core_auth_http_and_ignore_dev_deps() {
        let meta = parse_meta(
            r#"{
                "workspace_members": ["id-core", "id-auth", "id-http"],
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
                            { "name": "svrkit-server", "kind": "dev" }
                        ]
                    },
                    {
                        "id": "id-http",
                        "name": "svrkit-http",
                        "dependencies": [
                            { "name": "svrkit-core", "kind": null },
                            { "name": "percent-encoding", "kind": null },
                            { "name": "tokio", "kind": "dev" }
                        ]
                    }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&meta).is_ok());
        assert!(verify_pure_core_deps(&meta).is_ok());

        for bad in [
            r#"{
                "workspace_members": ["id-core"],
                "packages": [{
                    "id": "id-core",
                    "name": "svrkit-core",
                    "dependencies": [{ "name": "tokio", "kind": null }]
                }]
            }"#,
            r#"{
                "workspace_members": ["id-http"],
                "packages": [{
                    "id": "id-http",
                    "name": "svrkit-http",
                    "dependencies": [{ "name": "tokio", "kind": null }]
                }]
            }"#,
            r#"{
                "workspace_members": ["id-http"],
                "packages": [{
                    "id": "id-http",
                    "name": "svrkit-http",
                    "dependencies": [{ "name": "axum", "kind": null }]
                }]
            }"#,
        ] {
            assert!(
                verify_pure_core_deps(&parse_meta(bad)).is_err(),
                "expected pure-core dep violation for `{bad}`"
            );
        }
    }

    #[test]
    fn adapters_including_testing_and_llm_must_not_normal_depend_on_server() {
        for adapter in [
            "svrkit-testing",
            "svrkit-http-client",
            "svrkit-llm",
            "svrkit-http",
        ] {
            let bad = parse_meta(&format!(
                r#"{{
                    "workspace_members": ["id-adapter", "id-server"],
                    "packages": [
                        {{
                            "id": "id-adapter",
                            "name": "{adapter}",
                            "dependencies": [{{ "name": "svrkit-server", "kind": null }}]
                        }},
                        {{ "id": "id-server", "name": "svrkit-server", "dependencies": [] }}
                    ]
                }}"#
            ));
            let err =
                verify_workspace_dag(&bad).expect_err("adapter/testing must not depend on server");
            assert!(err.contains("svrkit-server"));
        }

        // http-client must not depend on llm; sqlite/postgres must not depend on http.
        let bad_client_llm = parse_meta(
            r#"{
                "workspace_members": ["id-client", "id-llm"],
                "packages": [
                    {
                        "id": "id-client",
                        "name": "svrkit-http-client",
                        "dependencies": [{ "name": "svrkit-llm", "kind": null }]
                    },
                    { "id": "id-llm", "name": "svrkit-llm", "dependencies": [] }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&bad_client_llm).is_err());

        let bad_db_http = parse_meta(
            r#"{
                "workspace_members": ["id-pg", "id-http"],
                "packages": [
                    {
                        "id": "id-pg",
                        "name": "svrkit-postgres",
                        "dependencies": [{ "name": "svrkit-http", "kind": null }]
                    },
                    { "id": "id-http", "name": "svrkit-http", "dependencies": [] }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&bad_db_http).is_err());

        // Valid 0.3 testing and llm edges pass.
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-core", "id-cfg", "id-rt", "id-http", "id-axum", "id-test", "id-client", "id-llm"],
                "packages": [
                    { "id": "id-core", "name": "svrkit-core", "dependencies": [] },
                    { "id": "id-cfg", "name": "svrkit-config", "dependencies": [{ "name": "svrkit-core" }] },
                    { "id": "id-rt", "name": "svrkit-runtime", "dependencies": [{ "name": "svrkit-core" }] },
                    { "id": "id-http", "name": "svrkit-http", "dependencies": [{ "name": "svrkit-core" }] },
                    {
                        "id": "id-axum",
                        "name": "svrkit-axum",
                        "dependencies": [
                            { "name": "svrkit-core" },
                            { "name": "svrkit-http" },
                            { "name": "svrkit-runtime" }
                        ]
                    },
                    {
                        "id": "id-test",
                        "name": "svrkit-testing",
                        "features": { "default": [], "auth": ["svrkit-axum/auth"] },
                        "dependencies": [
                            { "name": "svrkit-axum" },
                            { "name": "svrkit-http" },
                            { "name": "svrkit-runtime" }
                        ]
                    },
                    {
                        "id": "id-client",
                        "name": "svrkit-http-client",
                        "features": { "default": [], "router": ["dep:axum"], "oidc": ["dep:oauth2"] },
                        "dependencies": [
                            { "name": "svrkit-core" },
                            { "name": "svrkit-runtime" },
                            { "name": "axum", "optional": true },
                            { "name": "oauth2", "optional": true }
                        ]
                    },
                    {
                        "id": "id-llm",
                        "name": "svrkit-llm",
                        "dependencies": [
                            { "name": "svrkit-core" },
                            { "name": "svrkit-http-client" },
                            { "name": "svrkit-runtime" }
                        ]
                    }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&valid).is_ok());
    }

    #[test]
    fn axum_may_depend_on_auth_only_behind_explicit_non_default_auth_feature() {
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-core", "id-auth", "id-axum"],
                "packages": [
                    { "id": "id-core", "name": "svrkit-core", "dependencies": [] },
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [{ "name": "svrkit-core" }] },
                    {
                        "id": "id-axum",
                        "name": "svrkit-axum",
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
                "workspace_members": ["id-auth", "id-axum"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-axum",
                        "name": "svrkit-axum",
                        "features": { "auth": ["dep:svrkit-auth"] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": false }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-auth", "id-axum"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-axum",
                        "name": "svrkit-axum",
                        "features": { "default": ["auth"], "auth": ["dep:svrkit-auth"] },
                        "dependencies": [{ "name": "svrkit-auth", "optional": true }]
                    }
                ]
            }"#,
            r#"{
                "workspace_members": ["id-auth", "id-axum"],
                "packages": [
                    { "id": "id-auth", "name": "svrkit-auth", "dependencies": [] },
                    {
                        "id": "id-axum",
                        "name": "svrkit-axum",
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
    fn unregistered_workspace_package_without_deps_is_rejected() {
        let unregistered = parse_meta(
            r#"{
                "workspace_members": ["id-new"],
                "packages": [{
                    "id": "id-new",
                    "name": "svrkit-unregistered",
                    "dependencies": []
                }]
            }"#,
        );
        let err = verify_workspace_dag(&unregistered)
            .expect_err("unregistered workspace package must be rejected");
        assert!(err.contains("svrkit-unregistered"));
        assert!(err.contains("ALLOWED_WORKSPACE_EDGES"));
    }

    #[test]
    fn root_facade_and_server_enforce_03_feature_boundaries_and_reject_legacy_names() {
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-root", "id-server", "id-core", "id-rt", "id-cfg"],
                "packages": [
                    { "id": "id-core", "name": "svrkit-core", "dependencies": [] },
                    { "id": "id-rt", "name": "svrkit-runtime", "dependencies": [] },
                    { "id": "id-cfg", "name": "svrkit-config", "dependencies": [] },
                    {
                        "id": "id-server",
                        "name": "svrkit-server",
                        "features": {
                            "default": [],
                            "telemetry": ["dep:tracing-subscriber", "dep:svrkit-config"],
                            "rustls-ring": ["dep:rustls"]
                        },
                        "dependencies": [
                            { "name": "svrkit-runtime" },
                            { "name": "svrkit-config", "optional": true },
                            { "name": "tracing-subscriber", "optional": true },
                            { "name": "rustls", "optional": true }
                        ]
                    },
                    {
                        "id": "id-root",
                        "name": "svrkit",
                        "features": {
                            "default": ["server"],
                            "runtime": ["svrkit-runtime/tokio"],
                            "http": ["dep:svrkit-http"],
                            "auth": ["dep:svrkit-auth", "svrkit-axum?/auth", "svrkit-testing?/auth"],
                            "iam-access": ["dep:svrkit-iam", "svrkit-iam/access", "svrkit-axum?/iam-access", "svrkit-postgres?/iam-access", "svrkit-sqlite?/iam-access"],
                            "iam-identity": ["dep:svrkit-iam", "svrkit-iam/identity", "svrkit-axum?/iam-identity", "svrkit-postgres?/iam-identity", "svrkit-sqlite?/iam-identity"],
                            "iam": ["iam-access", "iam-identity"],
                            "iam-password": ["dep:svrkit-iam", "svrkit-iam/password"],
                            "iam-oidc": ["iam-identity", "http-client", "svrkit-http-client/oidc"],
                            "axum": ["http", "runtime", "dep:svrkit-axum"],
                            "server": ["axum", "dep:svrkit-server"],
                            "telemetry": ["server", "svrkit-server/telemetry"],
                            "rustls-ring": ["server", "svrkit-server/rustls-ring"],
                            "s3-presign": ["dep:svrkit-object-store"],
                            "object-store": ["s3-presign", "svrkit-object-store/backend"],
                            "http-client": ["dep:svrkit-http-client"],
                            "http-client-router": ["http-client", "svrkit-http-client/router"],
                            "llm": ["http-client", "dep:svrkit-llm"],
                            "openapi": ["dep:svrkit-openapi"],
                            "openapi-export": ["openapi", "svrkit-openapi/fs"],
                            "openapi-axum": ["openapi", "svrkit-openapi/axum"],
                            "openapi-utoipa": ["openapi", "svrkit-openapi/utoipa"],
                            "openapi-schemars": ["openapi", "svrkit-openapi/schemars"],
                            "openapi-scalar": ["openapi-axum", "svrkit-openapi/scalar"],
                            "sqlite": ["dep:svrkit-sqlite"],
                            "postgres": ["dep:svrkit-postgres"],
                            "mcp-gateway": ["axum", "dep:svrkit-mcp-gateway"],
                            "dotenv": ["svrkit-config/dotenv"],
                            "toml": ["svrkit-config/toml"],
                            "testing": ["axum", "dep:svrkit-testing"]
                        },
                        "dependencies": [
                            { "name": "svrkit-core" },
                            { "name": "svrkit-runtime" },
                            { "name": "svrkit-config" },
                            { "name": "svrkit-server", "optional": true }
                        ]
                    }
                ]
            }"#,
        );
        assert!(verify_workspace_dag(&valid).is_ok());

        for legacy in [
            "ai-client",
            "telemetry-tracing",
            "host",
            "client",
            "client-router",
            "storage",
            "db-postgres",
            "db-sqlite",
            "mcp",
            "test-support",
        ] {
            for (id, pkg_name, base_features) in [
                (
                    "id-root",
                    "svrkit",
                    r#""default": ["server"], "server": [], "#,
                ),
                ("id-server", "svrkit-server", r#""default": [], "#),
            ] {
                let bad_legacy = parse_meta(&format!(
                    r#"{{
                        "workspace_members": ["{id}"],
                        "packages": [{{
                            "id": "{id}",
                            "name": "{pkg_name}",
                            "features": {{ {base_features}"{legacy}": [] }},
                            "dependencies": []
                        }}]
                    }}"#
                ));
                let err = verify_workspace_dag(&bad_legacy)
                    .expect_err("removed 0.2 feature must be rejected");
                assert!(
                    err.contains(pkg_name) && err.contains(legacy),
                    "error `{err}` should name package `{pkg_name}` and removed feature `{legacy}`"
                );
            }
        }

        for bad in [
            // Default must be ["server"], not ["axum", "server"] or ["auth"].
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": { "default": ["axum", "server"], "axum": [], "server": [] },
                    "dependencies": []
                }]
            }"#,
            // server pulling telemetry via default fails.
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["server"],
                        "server": ["telemetry"],
                        "telemetry": ["svrkit-server/telemetry"]
                    },
                    "dependencies": []
                }]
            }"#,
            // testing must not enable server.
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": { "default": ["server"], "server": [], "testing": ["server"] },
                    "dependencies": []
                }]
            }"#,
            // telemetry and rustls-ring must stay independent.
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["server"],
                        "server": [],
                        "telemetry": ["server", "rustls-ring"],
                        "rustls-ring": ["server"]
                    },
                    "dependencies": []
                }]
            }"#,
            // http-client must not enable llm.
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["server"],
                        "server": [],
                        "http-client": ["llm"],
                        "llm": []
                    },
                    "dependencies": []
                }]
            }"#,
            // Optional facade crate declared non-optional.
            r#"{
                "workspace_members": ["id-root", "id-openapi"],
                "packages": [
                    { "id": "id-openapi", "name": "svrkit-openapi", "dependencies": [] },
                    {
                        "id": "id-root",
                        "name": "svrkit",
                        "features": { "default": ["server"], "server": [] },
                        "dependencies": [{ "name": "svrkit-openapi", "optional": false }]
                    }
                ]
            }"#,
            // External normal dependency on root facade.
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": { "default": ["server"], "server": [] },
                    "dependencies": [{ "name": "serde", "kind": null }]
                }]
            }"#,
            // svrkit-server telemetry enabling rustls.
            r#"{
                "workspace_members": ["id-server"],
                "packages": [{
                    "id": "id-server",
                    "name": "svrkit-server",
                    "features": {
                        "default": [],
                        "telemetry": ["dep:tracing-subscriber", "rustls-ring"],
                        "rustls-ring": ["dep:rustls"]
                    },
                    "dependencies": []
                }]
            }"#,
        ] {
            assert!(
                verify_workspace_dag(&parse_meta(bad)).is_err(),
                "expected DAG/feature violation for `{bad}`"
            );
        }
    }

    #[test]
    fn required_targets_check_validates_examples_and_contract_suites() {
        let valid = parse_meta(
            r#"{
                "workspace_members": ["id-root", "id-compat"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "targets": [
                        { "name": "integration", "kind": ["test"] },
                        { "name": "iam_contracts", "kind": ["test"] },
                        { "name": "minimal", "kind": ["example"] },
                        { "name": "modular-fcis-api", "kind": ["example"] },
                        { "name": "streaming-sse", "kind": ["example"] }
                    ]
                }, {
                    "id": "id-compat",
                    "name": "svrkit-compat",
                    "targets": [
                        { "name": "compatibility", "kind": ["test"] }
                    ]
                }]
            }"#,
        );
        assert!(verify_required_targets(&valid).is_ok());

        let missing_example = parse_meta(
            r#"{
                "workspace_members": ["id-root", "id-compat"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "targets": [
                        { "name": "integration", "kind": ["test"] },
                        { "name": "iam_contracts", "kind": ["test"] },
                        { "name": "minimal", "kind": ["example"] }
                    ]
                }, {
                    "id": "id-compat",
                    "name": "svrkit-compat",
                    "targets": [
                        { "name": "compatibility", "kind": ["test"] }
                    ]
                }]
            }"#,
        );
        let err =
            verify_required_targets(&missing_example).expect_err("missing examples must fail");
        assert!(err.contains("modular-fcis-api"));
    }

    #[test]
    fn real_workspace_metadata_and_iam_oidc_mutations() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let output = std::process::Command::new(
            std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()),
        )
        .current_dir(root)
        .args([
            "metadata",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .output()
        .expect("spawn cargo metadata");
        assert!(output.status.success(), "cargo metadata failed");
        let base: CargoMetadata =
            serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
        verify_workspace_dag(&base).expect("workspace DAG passes");
        verify_required_targets(&base).expect("required targets pass");
        verify_pure_core_deps(&base).expect("pure-core deps pass");

        fn pkg_mut<'a>(meta: &'a mut CargoMetadata, name: &str) -> &'a mut Package {
            meta.packages
                .iter_mut()
                .find(|p| p.name == name)
                .unwrap_or_else(|| panic!("missing `{name}`"))
        }
        fn add_dep(pkg: &mut Package, name: &str) {
            pkg.dependencies.push(Dependency {
                name: name.to_owned(),
                kind: None,
                optional: false,
                uses_default_features: None,
                features: Vec::new(),
            });
        }

        fn dep_mut<'a>(pkg: &'a mut Package, name: &str) -> &'a mut Dependency {
            pkg.dependencies
                .iter_mut()
                .find(|d| d.name == name)
                .unwrap_or_else(|| panic!("missing dep `{name}`"))
        }
        let assert_dag_err = |pkg: &str, mutate: fn(&mut Package)| {
            let mut mutated = base.clone();
            mutate(pkg_mut(&mut mutated, pkg));
            assert!(
                verify_workspace_dag(&mutated).is_err(),
                "expected DAG failure on `{pkg}`"
            );
        };

        assert_dag_err("svrkit-iam", |p| add_dep(p, "svrkit-http"));
        assert_dag_err("svrkit-axum", |p| dep_mut(p, "svrkit-iam").optional = false);
        assert_dag_err("svrkit-sqlite", |p| {
            dep_mut(p, "svrkit-iam").optional = false
        });
        assert_dag_err("svrkit-postgres", |p| {
            dep_mut(p, "svrkit-iam").optional = false;
        });
        assert_dag_err("svrkit-axum", |p| {
            p.features
                .get_mut("default")
                .expect("default")
                .push("iam".into());
        });
        assert_dag_err("svrkit-sqlite", |p| {
            p.features
                .get_mut("default")
                .expect("default")
                .push("iam".into());
        });
        assert_dag_err("svrkit-postgres", |p| {
            p.features
                .get_mut("default")
                .expect("default")
                .push("iam".into());
        });
        assert_dag_err("svrkit", |p| dep_mut(p, "svrkit-iam").optional = false);
        assert_dag_err("svrkit-iam", |p| dep_mut(p, "svrkit-auth").optional = false);
        assert_dag_err("svrkit-iam", |p| {
            dep_mut(p, "argon2").uses_default_features = Some(true);
        });
        assert_dag_err("svrkit-iam", |p| {
            p.features
                .get_mut("access")
                .expect("access")
                .push("dep:svrkit-auth".into());
        });
        assert_dag_err("svrkit-iam", |p| {
            p.features.remove("identity");
        });
        assert_dag_err("svrkit", |p| {
            p.features
                .get_mut("iam")
                .expect("iam")
                .push("iam-password".into());
        });
        assert_dag_err("svrkit", |p| {
            p.features.remove("iam-oidc");
        });
        assert_dag_err("svrkit", |p| {
            p.features
                .get_mut("iam-oidc")
                .expect("oidc")
                .push("server".into());
        });
        assert_dag_err("svrkit", |p| {
            p.features
                .get_mut("http-client")
                .expect("hc")
                .push("svrkit-http-client/oidc".into());
        });
        assert_dag_err("svrkit-http-client", |p| {
            dep_mut(p, "oauth2").optional = false;
        });
        assert_dag_err("svrkit-http-client", |p| {
            p.features.remove("oidc");
        });
        assert_dag_err("svrkit-workflow", |p| {
            dep_mut(p, "svrkit-sqlite").optional = false;
        });
        assert_dag_err("svrkit-workflow", |p| {
            p.features
                .get_mut("default")
                .expect("default")
                .push("sqlite".into());
        });
        assert_dag_err("svrkit-sqlite", |p| add_dep(p, "svrkit-workflow"));
        assert_dag_err("svrkit-postgres", |p| add_dep(p, "svrkit-workflow"));
        assert_dag_err("svrkit-sqlite", |p| add_dep(p, "svrkit-ledger"));
        assert_dag_err("svrkit-postgres", |p| add_dep(p, "svrkit-payment"));
        assert_dag_err("svrkit-notify", |p| add_dep(p, "svrkit-workflow"));
        assert_dag_err("svrkit-ledger", |p| add_dep(p, "svrkit-payment"));
        assert_dag_err("svrkit-payment", |p| add_dep(p, "svrkit-ledger"));
        assert_dag_err("svrkit-payment", |p| add_dep(p, "svrkit-http"));
        assert_dag_err("svrkit-ledger", |p| {
            dep_mut(p, "svrkit-sqlite").optional = false;
        });
        assert_dag_err("svrkit-payment", |p| {
            p.features
                .get_mut("default")
                .expect("default")
                .push("postgres".into());
        });

        // Every crates/* package must map to a valid kernel/infra/mech/host directory tier.
        for pkg in base.workspace_packages() {
            if !matches!(pkg.name.as_str(), "svrkit" | "svrkit-compat" | "xtask") {
                assert!(
                    crate_directory_tier(&pkg.manifest_path)
                        .expect("valid tier")
                        .is_some(),
                    "expected directory tier for `{}` (`{}`)",
                    pkg.name,
                    pkg.manifest_path.display()
                );
            }
        }

        // Directory-tier partial-order enforcement (L0 kernel < L1 infra < L2 mech < L3 host).
        assert_eq!(
            crate_directory_tier(Path::new("/ws/crates/mech/workflow/Cargo.toml")).unwrap(),
            Some((2, "mech"))
        );
        assert_eq!(
            crate_directory_tier(Path::new("/ws/crates/mech/notify/Cargo.toml")).unwrap(),
            Some((2, "mech"))
        );
        assert!(crate_directory_tier(Path::new("/ws/crates/engine/workflow/Cargo.toml")).is_err());
        assert!(
            verify_directory_tier_edge(
                "svrkit-workflow",
                (2, "mech"),
                "svrkit-sqlite",
                (1, "infra")
            )
            .is_ok()
        );
        assert!(
            verify_directory_tier_edge(
                "svrkit-object-store",
                (1, "infra"),
                "svrkit-http-client",
                (1, "infra")
            )
            .is_ok()
        );
        assert!(
            verify_directory_tier_edge(
                "svrkit-sqlite",
                (1, "infra"),
                "svrkit-workflow",
                (2, "mech")
            )
            .is_err()
        );
        assert!(
            verify_directory_tier_edge(
                "svrkit-notify",
                (2, "mech"),
                "svrkit-workflow",
                (2, "mech")
            )
            .is_err()
        );
        assert!(
            verify_directory_tier_edge("svrkit-core", (0, "kernel"), "svrkit-auth", (2, "mech"))
                .is_err()
        );

        // Pure-core dep & required target negative mutations.
        for forbidden in ["oauth2", "getrandom"] {
            let mut mutated = base.clone();
            add_dep(pkg_mut(&mut mutated, "svrkit-iam"), forbidden);
            assert!(verify_pure_core_deps(&mutated).is_err());
        }
        let mut missing_target = base.clone();
        pkg_mut(&mut missing_target, "svrkit")
            .targets
            .retain(|t| t.name != "iam_contracts");
        assert!(
            verify_required_targets(&missing_target)
                .expect_err("missing iam_contracts must fail")
                .contains("iam_contracts")
        );
    }
}
