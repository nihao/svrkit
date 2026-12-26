//! Declarative `cargo tree -e normal` isolation rules, dynamic root/sub-crate feature test
//! matrix (checking `--lib` without dev-dependencies before running tests), and libtest/doctest
//! output assertions for 0.3 workspace verification.

use std::collections::BTreeSet;
use std::path::Path;

use crate::dag::CargoMetadata;

pub const MIN_DOCTEST_COUNT: usize = 10;
pub const MIN_PG_IGNORED_TESTS: usize = 5;

const REQUIRED_COMPAT_SUITES: &[&str] = &["sport_contracts", "tproject_contracts"];
const REQUIRED_IAM_CONTRACT_SUITES: &[&str] = &[
    "access_contracts",
    "identity_contracts",
    "combined_iam_contracts",
    "password_contracts",
    "account_and_execution_contracts",
    "iam_axum_contracts",
    "iam_sqlite_contracts",
];
/// Curated root `svrkit` feature slices covering every declared public feature and every
/// `sub-mechanism x adapter` weak-dependency combination without redundantly compiling every
/// trivial single-feature re-export serially.
pub const CURATED_ROOT_FEATURE_RUNS: &[&str] = &[
    "http",
    "runtime,money",
    "toml,dotenv",
    "telemetry,rustls-ring",
    "s3-presign,object-store",
    "http-client,http-client-router,http-client-oidc",
    "llm,http-client-router",
    "notify,notify-http",
    "openapi,openapi-export,openapi-axum,openapi-utoipa,openapi-schemars,openapi-scalar",
    "mcp-gateway,testing",
    "outbox,sqlite",
    "outbox,postgres",
    "iam-access,iam-identity,iam,iam-password",
    "iam-access,axum",
    "iam,axum",
    "iam-identity,sqlite",
    "iam-access,sqlite",
    "iam,sqlite",
    "iam-access,postgres",
    "iam,postgres",
    "ledger,payment,workflow,sqlite",
    "ledger,payment,workflow,postgres",
];

/// Zero-Tokio kernel crates verified together under `--no-default-features`.
pub const PURE_FOUNDATION_CRATES: &[&str] = &[
    "svrkit-core",
    "svrkit-http",
    "svrkit-config",
    "svrkit-runtime",
];

/// Mechanism crates (R4 guarantees zero mechanism->mechanism edges) verified together under
/// `--no-default-features`.
pub const PURE_MECHANISM_CRATES: &[&str] = &[
    "svrkit-iam",
    "svrkit-ledger",
    "svrkit-notify",
    "svrkit-payment",
    "svrkit-workflow",
    "svrkit-llm",
    "svrkit-mcp-gateway",
];

/// Infrastructure crates verified together under `--no-default-features`.
pub const INFRA_NO_DEFAULT_CRATES: &[&str] = &[
    "svrkit-object-store",
    "svrkit-openapi",
    "svrkit-http-client",
    "svrkit-axum",
    "svrkit-db",
];

/// Host crates verified together under `--no-default-features`.
pub const HOST_NO_DEFAULT_CRATES: &[&str] = &["svrkit-testing", "svrkit-server"];

/// Isolated sub-crate feature runs covering every `#[cfg(all(...))]` sub-mechanism x adapter
/// branch without workspace `--all-features` unification.
pub const SUBCRATE_ISOLATED_FEATURES: &[(&str, &str)] = &[
    ("svrkit-core", "money"),
    ("svrkit-core", "outbox"),
    ("svrkit-runtime", "outbox"),
    ("svrkit-runtime", "telemetry"),
    ("svrkit-runtime", "rustls-ring"),
    ("svrkit-db", "sqlite"),
    ("svrkit-db", "postgres"),
    ("svrkit-db", "sqlite,outbox"),
    ("svrkit-db", "postgres,outbox"),
    ("svrkit-db", "sqlite,postgres,outbox,money"),
    ("svrkit-iam", "access"),
    ("svrkit-iam", "identity"),
    ("svrkit-iam", "password"),
    ("svrkit-iam", "password,runtime"),
    ("svrkit-iam", "access,identity,testing"),
    ("svrkit-iam", "identity,sqlite"),
    ("svrkit-iam", "access,sqlite"),
    ("svrkit-iam", "identity,access,sqlite"),
    ("svrkit-iam", "identity,postgres"),
    ("svrkit-iam", "access,postgres"),
    ("svrkit-iam", "identity,access,postgres"),
    ("svrkit-iam", "identity,tower"),
    ("svrkit-iam", "access,axum"),
    ("svrkit-iam", "identity,axum"),
    ("svrkit-iam", "identity,access,axum"),
    ("svrkit-openapi", "fs"),
    ("svrkit-openapi", "axum"),
    ("svrkit-http-client", "router"),
    ("svrkit-http-client", "oidc"),
    ("svrkit-notify", "http"),
    ("svrkit-llm", "http-client"),
    ("svrkit-mcp-gateway", "axum"),
    ("svrkit-ledger", "sqlite,testing"),
    ("svrkit-ledger", "postgres,testing"),
    ("svrkit-payment", "sqlite,testing"),
    ("svrkit-payment", "postgres,testing"),
    ("svrkit-workflow", "sqlite,testing"),
    ("svrkit-workflow", "postgres,testing"),
];

// ---------- Shared forbidden normal-dependency groups ----------

pub const NO_TOKIO_OR_IO: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "oauth2",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
];

const IAM_NO_RNG: &[&str] = &["getrandom", "rand"];
const IAM_NO_ARGON2_OR_RNG: &[&str] = &["argon2", "getrandom", "rand"];

pub const NO_DEFAULT_ROOT_FORBIDDEN: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "oauth2",
    "argon2",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
    "dotenvy",
    "toml",
    "svrkit-http",
    "svrkit-auth",
    "svrkit-iam",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-object-store",
    "svrkit-openapi",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-ledger",
    "svrkit-notify",
    "svrkit-payment",
    "svrkit-workflow",
];

pub const PURE_HTTP_SUBSET_FORBIDDEN: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "oauth2",
    "argon2",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
    "dotenvy",
    "toml",
    "svrkit-auth",
    "svrkit-iam",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-object-store",
    "svrkit-openapi",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-ledger",
    "svrkit-notify",
    "svrkit-payment",
    "svrkit-workflow",
];

pub const SYNC_TOOL_SUBSET_FORBIDDEN: &[&str] = &[
    "tokio",
    "axum",
    "tower",
    "tower-http",
    "reqwest",
    "oauth2",
    "argon2",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
    "svrkit-http",
    "svrkit-iam",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
];

pub const DEFAULT_FACADE_FORBIDDEN: &[&str] = &[
    "svrkit-auth",
    "svrkit-iam",
    "argon2",
    "oauth2",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "reqwest",
    "svrkit-object-store",
    "svrkit-openapi",
    "utoipa",
    "schemars",
    "svrkit-db",
    "svrkit-sqlite",
    "rusqlite",
    "svrkit-postgres",
    "sqlx",
    "svrkit-mcp-gateway",
    "rmcp",
    "svrkit-ledger",
    "svrkit-notify",
    "svrkit-payment",
    "svrkit-workflow",
    "rustls",
    "webpki-roots",
    "ring",
    "aws-lc-rs",
    "native-tls",
    "openssl",
    "tracing-subscriber",
    "dotenvy",
    "toml",
];

pub const AXUM_DEFAULT_FORBIDDEN: &[&str] = &[
    "svrkit-auth",
    "svrkit-iam",
    "svrkit-server",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "rustls",
    "tracing-subscriber",
    "rusqlite",
    "sqlx",
    "rmcp",
];

pub const TESTING_FORBIDDEN: &[&str] = &[
    "svrkit-auth",
    "svrkit-server",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-object-store",
    "svrkit-openapi",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "rusqlite",
    "sqlx",
    "rmcp",
    "rustls",
    "tracing-subscriber",
];

pub const TELEMETRY_FORBIDDEN: &[&str] = &[
    "tokio",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "rustls",
    "webpki-roots",
    "ring",
    "aws-lc-rs",
    "native-tls",
    "openssl",
    "svrkit-auth",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
];

pub const RUSTLS_RING_FORBIDDEN: &[&str] = &[
    "tokio",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "tracing-subscriber",
    "svrkit-auth",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
];

pub const HTTP_CLIENT_FORBIDDEN: &[&str] = &[
    "svrkit-llm",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-auth",
    "svrkit-iam",
    "svrkit-object-store",
    "svrkit-openapi",
    "oauth2",
    "argon2",
];

/// Isolation boundary for `notify-http` (permits zero-Tokio `svrkit-http` for `OutboundUrlPolicy`
/// and `webhook` signing while still forbidding Axum/server/DB/LLM/IAM/OAuth2).
pub const NOTIFY_HTTP_FORBIDDEN: &[&str] = &[
    "svrkit-llm",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-auth",
    "svrkit-iam",
    "svrkit-object-store",
    "svrkit-openapi",
    "oauth2",
    "argon2",
];

/// Isolation boundary for `http-client-oidc` (allows `svrkit-http-client`, `oauth2`, forbids `svrkit-iam`/`svrkit-auth`/`axum`/`server`).
pub const HTTP_CLIENT_OIDC_FORBIDDEN: &[&str] = &[
    "svrkit-iam",
    "svrkit-auth",
    "svrkit-llm",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-object-store",
    "svrkit-openapi",
    "argon2",
];

pub const HTTP_CLIENT_ROUTER_FORBIDDEN: &[&str] = &[
    "oauth2",
    "svrkit-iam",
    "argon2",
    "svrkit-llm",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-auth",
    "svrkit-object-store",
    "svrkit-openapi",
];

pub const LLM_FORBIDDEN: &[&str] = &[
    "oauth2",
    "svrkit-iam",
    "argon2",
    "axum",
    "svrkit-axum",
    "svrkit-server",
    "svrkit-testing",
    "rusqlite",
    "sqlx",
    "rmcp",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "svrkit-auth",
    "svrkit-object-store",
    "svrkit-openapi",
];

pub const OPENAPI_AXUM_FORBIDDEN: &[&str] = &[
    "svrkit-server",
    "svrkit-axum",
    "svrkit-http",
    "svrkit-testing",
    "svrkit-auth",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-object-store",
    "svrkit-sqlite",
    "svrkit-postgres",
    "svrkit-mcp-gateway",
    "utoipa",
    "schemars",
    "rusqlite",
    "sqlx",
    "rmcp",
    "reqwest",
];

pub const MCP_FORBIDDEN: &[&str] = &[
    "svrkit-server",
    "svrkit-testing",
    "svrkit-auth",
    "rusqlite",
    "sqlx",
    "svrkit-db",
    "svrkit-sqlite",
    "svrkit-postgres",
    "reqwest",
    "svrkit-http-client",
    "svrkit-llm",
    "svrkit-object-store",
    "svrkit-openapi",
];

pub const DB_NO_DEFAULT_FORBIDDEN: &[&str] = &[
    "sqlx",
    "sqlx-sqlite",
    "sqlx-postgres",
    "rusqlite",
    "svrkit-server",
    "svrkit-http",
    "svrkit-axum",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "axum",
    "reqwest",
    "rmcp",
    "svrkit-mcp-gateway",
];

pub const SQLITE_FORBIDDEN: &[&str] = &[
    "svrkit-postgres",
    "sqlx-postgres",
    "rusqlite",
    "svrkit-server",
    "svrkit-http",
    "svrkit-axum",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "axum",
    "reqwest",
    "rmcp",
    "svrkit-mcp-gateway",
];

pub const POSTGRES_FORBIDDEN: &[&str] = &[
    "svrkit-sqlite",
    "sqlx-sqlite",
    "rusqlite",
    "svrkit-server",
    "svrkit-http",
    "svrkit-axum",
    "svrkit-testing",
    "svrkit-http-client",
    "svrkit-llm",
    "axum",
    "reqwest",
    "rmcp",
    "svrkit-mcp-gateway",
];

#[derive(Debug, Clone, Copy)]
pub struct TreeCheck {
    pub package: &'static str,
    pub no_default_features: bool,
    pub features: Option<&'static str>,
    pub forbidden: &'static [&'static str],
    pub extra_forbidden: &'static [&'static str],
    pub required: &'static [&'static str],
}

impl TreeCheck {
    const fn no_default(package: &'static str, forbidden: &'static [&'static str]) -> Self {
        Self {
            package,
            no_default_features: true,
            features: None,
            forbidden,
            extra_forbidden: &[],
            required: &[],
        }
    }

    const fn default_of(package: &'static str, forbidden: &'static [&'static str]) -> Self {
        Self {
            package,
            no_default_features: false,
            features: None,
            forbidden,
            extra_forbidden: &[],
            required: &[],
        }
    }

    const fn single_feature(
        package: &'static str,
        features: &'static str,
        forbidden: &'static [&'static str],
    ) -> Self {
        Self {
            package,
            no_default_features: true,
            features: Some(features),
            forbidden,
            extra_forbidden: &[],
            required: &[],
        }
    }

    const fn with_extra_forbidden(mut self, extra_forbidden: &'static [&'static str]) -> Self {
        self.extra_forbidden = extra_forbidden;
        self
    }

    const fn with_required(mut self, required: &'static [&'static str]) -> Self {
        self.required = required;
        self
    }

    pub fn label(&self) -> String {
        match (self.no_default_features, self.features) {
            (true, Some(f)) => format!("{} --no-default-features --features {f}", self.package),
            (true, None) => format!("{} --no-default-features", self.package),
            (false, Some(f)) => format!("{} --features {f}", self.package),
            (false, None) => format!("{} (default)", self.package),
        }
    }

    pub fn cargo_args(&self) -> Vec<String> {
        let mut args = vec!["tree".to_owned(), "-p".to_owned(), self.package.to_owned()];
        if self.no_default_features {
            args.push("--no-default-features".to_owned());
        }
        if let Some(features) = self.features {
            args.push("--features".to_owned());
            args.push(features.to_owned());
        }
        args.extend(["-e", "normal", "--prefix", "none"].map(str::to_owned));
        args
    }
}

/// Complete `cargo tree -e normal` dependency isolation table for 0.3 architecture invariants.
pub const TREE_CHECKS: &[TreeCheck] = &[
    // Zero-Tokio / zero-I/O pure cores, no-default root, pure http subset & sync tool subsets
    TreeCheck::no_default("svrkit", NO_DEFAULT_ROOT_FORBIDDEN),
    TreeCheck::default_of("svrkit-core", NO_TOKIO_OR_IO),
    TreeCheck::default_of("svrkit-http", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-ledger", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-payment", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-workflow", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-notify", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-config", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-runtime", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-object-store", NO_TOKIO_OR_IO),
    TreeCheck::no_default("svrkit-openapi", NO_TOKIO_OR_IO),
    TreeCheck::single_feature("svrkit", "http", PURE_HTTP_SUBSET_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "toml,dotenv", SYNC_TOOL_SUBSET_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "s3-presign", SYNC_TOOL_SUBSET_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "openapi", SYNC_TOOL_SUBSET_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "ledger", NO_TOKIO_OR_IO)
        .with_extra_forbidden(&["svrkit-payment", "svrkit-workflow", "svrkit-http"])
        .with_required(&["svrkit-ledger", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "payment", NO_TOKIO_OR_IO)
        .with_extra_forbidden(&["svrkit-ledger", "svrkit-workflow", "svrkit-http"])
        .with_required(&["svrkit-payment", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "workflow", NO_TOKIO_OR_IO)
        .with_required(&["svrkit-workflow", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "notify", NO_TOKIO_OR_IO).with_required(&[
        "svrkit-notify",
        "svrkit-http",
        "svrkit-core",
    ]),
    TreeCheck::single_feature("svrkit", "notify-http", NOTIFY_HTTP_FORBIDDEN).with_required(&[
        "svrkit-notify",
        "svrkit-http",
        "svrkit-http-client",
        "reqwest",
    ]),
    // Pure IAM sub-crate & root features: zero Tokio/SQLx/Axum, strict argon2/RNG/oauth2 isolation
    TreeCheck::no_default("svrkit-iam", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-core"]),
    TreeCheck::single_feature("svrkit-iam", "access", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-core"]),
    TreeCheck::single_feature("svrkit-iam", "identity", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-core"]),
    TreeCheck::single_feature("svrkit-iam", "password", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_RNG)
        .with_required(&["argon2", "svrkit-core", "secrecy"]),
    TreeCheck::single_feature("svrkit-iam", "access,identity,password", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_RNG)
        .with_required(&["svrkit-core", "argon2"]),
    TreeCheck::single_feature("svrkit", "iam-access", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-iam", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "iam-identity", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-iam", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "iam", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_ARGON2_OR_RNG)
        .with_required(&["svrkit-iam", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "iam-password", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_RNG)
        .with_required(&["svrkit-iam", "argon2"]),
    TreeCheck::single_feature("svrkit", "iam,iam-password", NO_TOKIO_OR_IO)
        .with_extra_forbidden(IAM_NO_RNG)
        .with_required(&["svrkit-iam", "argon2"]),
    // Default facade (`server` -> `axum` -> `http` + `runtime`): excludes optional adapters, testing, TLS, tracing-subscriber
    TreeCheck::default_of("svrkit", DEFAULT_FACADE_FORBIDDEN),
    TreeCheck::default_of("svrkit-axum", AXUM_DEFAULT_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "axum", AXUM_DEFAULT_FORBIDDEN),
    // Testing harness: zero svrkit-server, zero optional adapters
    TreeCheck::no_default("svrkit-testing", TESTING_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "testing", TESTING_FORBIDDEN),
    // Telemetry (tracing-only) and rustls-ring stay in svrkit-runtime (zero server/axum/tokio/config) and mutually independent
    TreeCheck::single_feature("svrkit-runtime", "telemetry", TELEMETRY_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-config"]),
    TreeCheck::single_feature("svrkit", "telemetry", TELEMETRY_FORBIDDEN),
    TreeCheck::single_feature("svrkit-runtime", "rustls-ring", RUSTLS_RING_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-config"]),
    TreeCheck::single_feature("svrkit", "rustls-ring", RUSTLS_RING_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "llm,telemetry", LLM_FORBIDDEN)
        .with_required(&["svrkit-llm", "tracing-subscriber"]),
    // Outbound HTTP client (must not pull LLM/oauth2), OIDC (HTTP client + oauth2, zero iam/auth/server/axum/db/llm/argon2) & LLM client
    TreeCheck::no_default("svrkit-http-client", HTTP_CLIENT_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "http-client", HTTP_CLIENT_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "http-client-router", HTTP_CLIENT_ROUTER_FORBIDDEN),
    TreeCheck::single_feature("svrkit-http-client", "oidc", HTTP_CLIENT_OIDC_FORBIDDEN)
        .with_required(&["oauth2", "reqwest"]),
    TreeCheck::single_feature("svrkit", "http-client-oidc", HTTP_CLIENT_OIDC_FORBIDDEN)
        .with_required(&["svrkit-http-client", "oauth2"]),
    TreeCheck::no_default("svrkit-llm", NO_TOKIO_OR_IO),
    TreeCheck::single_feature("svrkit-llm", "http-client", LLM_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "llm", LLM_FORBIDDEN),
    // OpenAPI Axum adapter: zero server/svrkit-axum/db/mcp/utoipa/schemars
    TreeCheck::single_feature("svrkit-openapi", "axum", OPENAPI_AXUM_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "openapi-axum", OPENAPI_AXUM_FORBIDDEN),
    // MCP: pure policy/metadata/jsonrpc excludes axum/tower; axum adapter forbids server/testing/db/client/llm/storage/openapi
    TreeCheck::no_default("svrkit-mcp-gateway", MCP_FORBIDDEN).with_extra_forbidden(&[
        "axum",
        "tower",
        "svrkit-axum",
    ]),
    TreeCheck::single_feature("svrkit-mcp-gateway", "axum", MCP_FORBIDDEN),
    TreeCheck::single_feature("svrkit", "mcp-gateway", MCP_FORBIDDEN),
    // Unified DB adapter (`svrkit-db`): driver features stay mutually isolated, zero rusqlite, zero HTTP/server/axum/client/mcp
    TreeCheck::no_default("svrkit-db", DB_NO_DEFAULT_FORBIDDEN).with_extra_forbidden(&[
        "svrkit-iam",
        "svrkit-auth",
        "svrkit-ledger",
        "svrkit-payment",
        "svrkit-workflow",
    ]),
    TreeCheck::single_feature("svrkit-db", "sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["sqlx-sqlite"]),
    TreeCheck::single_feature("svrkit", "sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "sqlx-sqlite"]),
    TreeCheck::single_feature("svrkit-iam", "identity,access,sqlite", SQLITE_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "iam,sqlite", SQLITE_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-iam"]),
    TreeCheck::single_feature("svrkit", "iam-access,sqlite", SQLITE_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-iam"]),
    TreeCheck::single_feature("svrkit-ledger", "sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "ledger,sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-ledger"]),
    TreeCheck::single_feature("svrkit-payment", "sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "payment,sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-payment"]),
    TreeCheck::single_feature("svrkit-workflow", "sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-iam", "svrkit-auth"])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "workflow,sqlite", SQLITE_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-iam", "svrkit-auth"])
        .with_required(&["svrkit-db", "svrkit-workflow"]),
    TreeCheck::single_feature("svrkit-db", "postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["sqlx-postgres"]),
    TreeCheck::single_feature("svrkit", "postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "sqlx-postgres"]),
    TreeCheck::single_feature("svrkit-iam", "identity,access,postgres", POSTGRES_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "iam,postgres", POSTGRES_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-iam"]),
    TreeCheck::single_feature("svrkit", "iam-access,postgres", POSTGRES_FORBIDDEN)
        .with_required(&["svrkit-db", "svrkit-iam"]),
    TreeCheck::single_feature("svrkit-ledger", "postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "ledger,postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-payment",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-ledger"]),
    TreeCheck::single_feature("svrkit-payment", "postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "payment,postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&[
            "svrkit-iam",
            "svrkit-auth",
            "svrkit-ledger",
            "svrkit-workflow",
        ])
        .with_required(&["svrkit-db", "svrkit-payment"]),
    TreeCheck::single_feature("svrkit-workflow", "postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-iam", "svrkit-auth"])
        .with_required(&["svrkit-db", "svrkit-core"]),
    TreeCheck::single_feature("svrkit", "workflow,postgres", POSTGRES_FORBIDDEN)
        .with_extra_forbidden(&["svrkit-iam", "svrkit-auth"])
        .with_required(&["svrkit-db", "svrkit-workflow"]),
    TreeCheck::single_feature(
        "svrkit",
        "iam-access,axum",
        &[
            "svrkit-auth",
            "svrkit-server",
            "svrkit-testing",
            "svrkit-sqlite",
            "svrkit-postgres",
            "sqlx",
            "rusqlite",
        ],
    )
    .with_required(&["svrkit-axum", "svrkit-iam"]),
];

pub fn verify_cargo_tree_isolation<F>(root: &Path, mut run_output: F) -> Result<(), String>
where
    F: FnMut(&Path, &[String]) -> Result<String, String>,
{
    for check in TREE_CHECKS {
        let args = check.cargo_args();
        let output = run_output(root, &args)?;
        check_tree_isolation(
            &check.label(),
            &output,
            check.forbidden,
            check.extra_forbidden,
            check.required,
        )?;
    }
    Ok(())
}

pub fn check_tree_isolation(
    label: &str,
    output: &str,
    forbidden: &[&str],
    extra_forbidden: &[&str],
    required: &[&str],
) -> Result<(), String> {
    let present: BTreeSet<&str> = output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for &needed in required {
        if !present.contains(needed) {
            return Err(format!(
                "dependency boundary violation for `{label}`: required normal dependency `{needed}` missing from cargo tree"
            ));
        }
    }
    for &banned in forbidden.iter().chain(extra_forbidden.iter()) {
        if present.contains(banned) {
            return Err(format!(
                "dependency isolation violation for `{label}`: forbidden normal dependency `{banned}` appeared in cargo tree"
            ));
        }
    }
    Ok(())
}

// ---------- Dynamic feature test matrix ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureMode {
    NoDefault,
    Default,
    Only(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureRun {
    pub packages: Vec<String>,
    pub mode: FeatureMode,
}

impl FeatureRun {
    pub fn label(&self) -> String {
        let pkgs = self.packages.join(",");
        match &self.mode {
            FeatureMode::NoDefault => format!("{pkgs} --no-default-features"),
            FeatureMode::Default => format!("{pkgs} (default)"),
            FeatureMode::Only(f) => format!("{pkgs} --no-default-features --features {f}"),
        }
    }

    pub fn cargo_args(&self, subcommand: &str, extra: &[&str]) -> Vec<String> {
        let mut args = vec![subcommand.to_owned()];
        for pkg in &self.packages {
            args.push("-p".to_owned());
            args.push(pkg.clone());
        }
        match &self.mode {
            FeatureMode::NoDefault => args.push("--no-default-features".to_owned()),
            FeatureMode::Default => {}
            FeatureMode::Only(f) => {
                args.push("--no-default-features".to_owned());
                args.push("--features".to_owned());
                args.push(f.clone());
            }
        }
        args.extend(extra.iter().map(|&s| s.to_owned()));
        args
    }
}

/// Builds the curated root `svrkit` feature matrix directly validated against Cargo metadata:
/// `--no-default-features`, default, and every curated `sub-mechanism x adapter` slice in
/// [`CURATED_ROOT_FEATURE_RUNS`].
///
/// Fails closed if any declared public feature of `svrkit` is uncovered by the curated matrix
/// (or default features), or if any entry references an undeclared feature.
pub fn build_root_feature_matrix(metadata: &CargoMetadata) -> Result<Vec<FeatureRun>, String> {
    let root_pkg = metadata.workspace_package("svrkit")?;
    let public_features: BTreeSet<&str> = root_pkg
        .features
        .keys()
        .map(String::as_str)
        .filter(|&name| name != "default" && !name.starts_with('_'))
        .collect();

    if public_features.is_empty() {
        return Err("root package `svrkit` declares no public features in metadata".to_owned());
    }

    let mut covered: BTreeSet<&str> = BTreeSet::new();
    if let Some(default_deps) = root_pkg.features.get("default") {
        for dep in default_deps {
            if public_features.contains(dep.as_str()) {
                covered.insert(dep.as_str());
            }
        }
    }

    for &combo in CURATED_ROOT_FEATURE_RUNS {
        for part in combo.split(',') {
            if !public_features.contains(part) {
                return Err(format!(
                    "curated root feature slice `{combo}` references undeclared feature `{part}`"
                ));
            }
            covered.insert(part);
        }
    }

    let missing: Vec<&str> = public_features.difference(&covered).copied().collect();
    if !missing.is_empty() {
        return Err(format!(
            "curated root feature matrix does not cover declared public feature(s): {}",
            missing.join(", ")
        ));
    }

    let mut runs = Vec::with_capacity(CURATED_ROOT_FEATURE_RUNS.len() + 2);
    let root = || vec!["svrkit".to_owned()];

    runs.push(FeatureRun {
        packages: root(),
        mode: FeatureMode::NoDefault,
    });
    runs.push(FeatureRun {
        packages: root(),
        mode: FeatureMode::Default,
    });
    for &combo in CURATED_ROOT_FEATURE_RUNS {
        runs.push(FeatureRun {
            packages: root(),
            mode: FeatureMode::Only(combo.to_owned()),
        });
    }

    Ok(runs)
}

pub fn build_subcrate_no_default_matrix() -> Vec<FeatureRun> {
    let mut runs = Vec::with_capacity(SUBCRATE_ISOLATED_FEATURES.len() + 4);
    for group in [
        PURE_FOUNDATION_CRATES,
        PURE_MECHANISM_CRATES,
        INFRA_NO_DEFAULT_CRATES,
        HOST_NO_DEFAULT_CRATES,
    ] {
        runs.push(FeatureRun {
            packages: group.iter().map(|&s| s.to_owned()).collect(),
            mode: FeatureMode::NoDefault,
        });
    }
    for &(crate_name, feature) in SUBCRATE_ISOLATED_FEATURES {
        runs.push(FeatureRun {
            packages: vec![crate_name.to_owned()],
            mode: FeatureMode::Only(feature.to_owned()),
        });
    }
    runs
}

// ---------- libtest & rustdoc output parsing / assertions ----------

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestSummary {
    pub suites: usize,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub passed_tests: Vec<String>,
}

pub fn parse_test_summary(stdout: &str) -> Result<TestSummary, String> {
    let mut summary = TestSummary::default();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(idx) = rest.rfind(" ... ok")
        {
            let tail = &rest[idx + " ... ok".len()..];
            if tail.is_empty() || tail.starts_with(" (") {
                summary.passed_tests.push(rest[..idx].to_owned());
            }
            continue;
        }

        let Some(rest) = line.strip_prefix("test result: ") else {
            continue;
        };
        let Some((status, counts)) = rest.split_once('.') else {
            return Err(format!("malformed test summary line: `{line}`"));
        };
        if status.trim() != "ok" {
            summary.failed += 1;
        }
        summary.suites += 1;

        for part in counts.split(';') {
            let part = part.trim();
            if let Some(n) = part.strip_suffix(" passed") {
                summary.passed += parse_count(n, line)?;
            } else if let Some(n) = part.strip_suffix(" failed") {
                summary.failed += parse_count(n, line)?;
            } else if let Some(n) = part.strip_suffix(" ignored") {
                summary.ignored += parse_count(n, line)?;
            }
        }
    }

    if summary.suites == 0 {
        return Err("no `test result:` summary found in cargo test output".to_owned());
    }
    Ok(summary)
}

fn parse_count(raw: &str, line: &str) -> Result<usize, String> {
    raw.trim()
        .parse::<usize>()
        .map_err(|err| format!("invalid count `{raw}` in `{line}`: {err}"))
}

pub fn verify_min_passed(
    label: &str,
    stdout: &str,
    min_passed: usize,
) -> Result<TestSummary, String> {
    let summary = parse_test_summary(stdout)?;
    if summary.failed > 0 {
        return Err(format!(
            "`{label}` reported {} failing test(s)",
            summary.failed
        ));
    }
    if summary.passed < min_passed {
        return Err(format!(
            "`{label}` executed only {} passing test(s), expected at least {min_passed}",
            summary.passed
        ));
    }
    Ok(summary)
}

#[derive(Debug, PartialEq, Eq)]
pub struct CompatReport {
    pub summary: TestSummary,
    pub suite_counts: Vec<(&'static str, usize)>,
}

pub fn verify_compatibility_output(stdout: &str) -> Result<CompatReport, String> {
    verify_contract_suites("compatibility", stdout, REQUIRED_COMPAT_SUITES)
}

pub fn verify_iam_contracts_output(stdout: &str) -> Result<CompatReport, String> {
    verify_contract_suites("iam_contracts", stdout, REQUIRED_IAM_CONTRACT_SUITES)
}

fn verify_contract_suites(
    label: &str,
    stdout: &str,
    required_suites: &[&'static str],
) -> Result<CompatReport, String> {
    let summary = verify_min_passed(label, stdout, required_suites.len())?;
    let mut suite_counts = Vec::with_capacity(required_suites.len());
    for &suite in required_suites {
        let count = summary
            .passed_tests
            .iter()
            .filter(|name| matches_contract_suite(name, suite))
            .count();
        if count == 0 {
            return Err(format!(
                "`{label}` executed 0 passing tests for required suite `{suite}` (must not pass silently)"
            ));
        }
        suite_counts.push((suite, count));
    }
    Ok(CompatReport {
        summary,
        suite_counts,
    })
}

fn matches_contract_suite(test_name: &str, suite: &str) -> bool {
    test_name
        .split("::")
        .any(|seg| seg == suite || seg.starts_with(suite))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestTargetSection {
    pub descriptor: String,
    pub stdout: String,
}

/// Pairs each `Running <descriptor> (<bin>)` target banner from Cargo's stderr with its
/// corresponding `running N tests ... test result: ...` stdout section in execution order.
pub fn parse_workspace_test_sections(
    stdout: &str,
    stderr: &str,
) -> Result<Vec<TestTargetSection>, String> {
    let mut descriptors = Vec::new();
    for raw_line in stderr.lines() {
        let trimmed = raw_line.trim();
        let Some(rest) = trimmed.strip_prefix("Running ") else {
            continue;
        };
        let desc = rest
            .split_once(" (")
            .map_or(rest, |(head, _)| head)
            .trim()
            .to_owned();
        if !desc.is_empty() {
            descriptors.push(desc);
        }
    }

    let mut sections = Vec::new();
    let mut current = String::new();
    for line in stdout.lines() {
        current.push_str(line);
        current.push('\n');
        if line.trim().starts_with("test result: ") {
            sections.push(std::mem::take(&mut current));
        }
    }

    if descriptors.len() != sections.len() {
        return Err(format!(
            "cargo test section mismatch: stderr reported {} `Running` target(s) but stdout contained {} `test result:` section(s)",
            descriptors.len(),
            sections.len()
        ));
    }

    Ok(descriptors
        .into_iter()
        .zip(sections)
        .map(|(descriptor, stdout)| TestTargetSection { descriptor, stdout })
        .collect())
}

/// Extracts the unique stdout section for an integration test target named `target_name`
/// (matching `tests/<target_name>.rs` or `tests/<target_name>/main.rs`).
pub fn extract_integration_target_section<'a>(
    sections: &'a [TestTargetSection],
    target_name: &str,
) -> Result<&'a str, String> {
    let flat = format!("tests/{target_name}.rs");
    let nested = format!("tests/{target_name}/main.rs");
    let mut matched = None;
    for section in sections {
        let normalized = section.descriptor.replace('\\', "/");
        if normalized == flat || normalized == nested {
            if matched.is_some() {
                return Err(format!(
                    "multiple workspace test sections matched integration target `{target_name}`"
                ));
            }
            matched = Some(section.stdout.as_str());
        }
    }
    matched.ok_or_else(|| {
        format!(
            "workspace test output missing required integration test target `{target_name}` (`{flat}` or `{nested}`)"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag::FORBIDDEN_LEGACY_FEATURES;

    fn parse_meta(json: &str) -> CargoMetadata {
        serde_json::from_str(json).expect("valid cargo metadata fixture")
    }

    fn check_tree_output(label: &str, output: &str, forbidden: &[&str]) -> Result<(), String> {
        check_tree_isolation(label, output, forbidden, &[], &[])
    }

    #[test]
    fn tree_checks_cover_03_targets_and_detect_isolation_violations() {
        assert!(!TREE_CHECKS.is_empty());
        let first = TREE_CHECKS.first().expect("non-empty TREE_CHECKS");
        assert_eq!(
            first.cargo_args(),
            vec![
                "tree",
                "-p",
                "svrkit",
                "--no-default-features",
                "-e",
                "normal",
                "--prefix",
                "none",
            ]
        );

        let labels: BTreeSet<String> = TREE_CHECKS.iter().map(TreeCheck::label).collect();
        for required in [
            "svrkit --no-default-features",
            "svrkit-http (default)",
            "svrkit --no-default-features --features http",
            "svrkit --no-default-features --features toml,dotenv",
            "svrkit --no-default-features --features axum",
            "svrkit-testing --no-default-features",
            "svrkit --no-default-features --features testing",
            "svrkit-runtime --no-default-features --features telemetry",
            "svrkit --no-default-features --features telemetry",
            "svrkit-runtime --no-default-features --features rustls-ring",
            "svrkit --no-default-features --features rustls-ring",
            "svrkit --no-default-features --features llm,telemetry",
            "svrkit --no-default-features --features http-client",
            "svrkit --no-default-features --features http-client-router",
            "svrkit --no-default-features --features http-client-oidc",
            "svrkit-llm --no-default-features",
            "svrkit-llm --no-default-features --features http-client",
            "svrkit --no-default-features --features llm",
            "svrkit-mcp-gateway --no-default-features",
            "svrkit-mcp-gateway --no-default-features --features axum",
            "svrkit-openapi --no-default-features --features axum",
            "svrkit --no-default-features --features openapi-axum",
        ] {
            assert!(
                labels.contains(required),
                "missing required tree check `{required}`"
            );
        }
        assert!(
            !TREE_CHECKS.iter().any(|check| {
                check.features.is_some_and(|feats| {
                    feats
                        .split(',')
                        .any(|feat| FORBIDDEN_LEGACY_FEATURES.contains(&feat))
                })
            }),
            "removed 0.2 features must not appear in TREE_CHECKS"
        );

        let clean = "svrkit v0.4.0\nsvrkit-core v0.4.0\nserde v1.0.219\n";
        assert!(
            check_tree_output(
                "svrkit --no-default-features",
                clean,
                NO_DEFAULT_ROOT_FORBIDDEN
            )
            .is_ok()
        );

        for (label, output, banned) in [
            (
                "no-default-pulls-http",
                "svrkit v0.3.0\nsvrkit-http v0.3.0\n",
                NO_DEFAULT_ROOT_FORBIDDEN,
            ),
            (
                "pure-http-pulls-tokio",
                "svrkit-http v0.3.0\ntokio v1.44.0\n",
                PURE_HTTP_SUBSET_FORBIDDEN,
            ),
            (
                "default-pulls-testing",
                "svrkit v0.3.0\nsvrkit-testing v0.3.0\n",
                DEFAULT_FACADE_FORBIDDEN,
            ),
            (
                "default-pulls-rustls",
                "svrkit v0.3.0\nrustls v0.23.43\n",
                DEFAULT_FACADE_FORBIDDEN,
            ),
            (
                "testing-pulls-server",
                "svrkit-testing v0.3.0\nsvrkit-server v0.3.0\n",
                TESTING_FORBIDDEN,
            ),
            (
                "telemetry-pulls-rustls",
                "svrkit-server v0.3.0\nrustls v0.23.43\n",
                TELEMETRY_FORBIDDEN,
            ),
            (
                "rustls-pulls-tracing-subscriber",
                "svrkit-server v0.3.0\ntracing-subscriber v0.3.19\n",
                RUSTLS_RING_FORBIDDEN,
            ),
            (
                "http-client-pulls-llm",
                "svrkit-http-client v0.3.0\nsvrkit-llm v0.3.0\n",
                HTTP_CLIENT_FORBIDDEN,
            ),
            (
                "llm-pulls-axum",
                "svrkit-llm v0.3.0\naxum v0.8.0\n",
                LLM_FORBIDDEN,
            ),
            (
                "openapi-axum-pulls-server",
                "svrkit-openapi v0.3.0\nsvrkit-server v0.3.0\n",
                OPENAPI_AXUM_FORBIDDEN,
            ),
            (
                "mcp-gateway",
                "svrkit-mcp-gateway v0.3.0\nsvrkit-server v0.3.0\n",
                MCP_FORBIDDEN,
            ),
            (
                "sqlite-pulls-http",
                "svrkit-sqlite v0.3.0\nsvrkit-http v0.3.0\n",
                SQLITE_FORBIDDEN,
            ),
            (
                "postgres-pulls-http",
                "svrkit-postgres v0.3.0\nsvrkit-http v0.3.0\n",
                POSTGRES_FORBIDDEN,
            ),
        ] {
            assert!(
                check_tree_output(label, output, banned).is_err(),
                "expected isolation failure for `{label}`"
            );
        }

        // Verify real IAM & OIDC TREE_CHECKS entries (positive + negative boundaries).
        let run_tree = |label: &str, crates: &str| {
            let check = TREE_CHECKS
                .iter()
                .find(|c| c.label() == label)
                .unwrap_or_else(|| panic!("missing tree check `{label}`"));
            check_tree_isolation(
                label,
                &crates.replace(' ', "\n"),
                check.forbidden,
                check.extra_forbidden,
                check.required,
            )
        };
        assert!(
            run_tree(
                "svrkit --no-default-features --features http-client-oidc",
                "svrkit svrkit-http-client oauth2",
            )
            .is_ok()
        );
        assert!(
            run_tree(
                "svrkit-http-client --no-default-features --features oidc",
                "svrkit-http-client reqwest oauth2",
            )
            .is_ok()
        );
        for (label, bad_crates) in [
            ("svrkit --no-default-features", "svrkit svrkit-iam"),
            ("svrkit (default)", "svrkit argon2"),
            ("svrkit (default)", "svrkit oauth2"),
            (
                "svrkit-iam --no-default-features --features access",
                "svrkit-iam svrkit-core argon2",
            ),
            (
                "svrkit --no-default-features --features iam",
                "svrkit svrkit-iam svrkit-core argon2",
            ),
            (
                "svrkit-iam --no-default-features --features password",
                "svrkit-iam argon2 secrecy getrandom",
            ),
            (
                "svrkit --no-default-features --features http-client-oidc",
                "svrkit svrkit-http-client svrkit-iam oauth2",
            ),
            (
                "svrkit --no-default-features --features http-client-oidc",
                "svrkit svrkit-http-client oauth2 argon2",
            ),
            (
                "svrkit --no-default-features --features llm,telemetry",
                "svrkit svrkit-llm tracing-subscriber svrkit-server",
            ),
            (
                "svrkit --no-default-features --features http-client",
                "svrkit svrkit-http-client oauth2",
            ),
            (
                "svrkit --no-default-features --features llm",
                "svrkit svrkit-llm oauth2",
            ),
        ] {
            assert!(
                run_tree(label, bad_crates).is_err(),
                "expected tree check failure for `{label}`"
            );
        }
    }

    #[test]
    fn root_and_subcrate_matrices_cover_all_03_features_and_isolated_subcrates() {
        let meta = parse_meta(
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["server"],
                        "runtime": [],
                        "money": [],
                        "outbox": [],
                        "http": [],
                        "iam-access": [],
                        "iam-identity": [],
                        "iam": [],
                        "iam-password": [],
                        "axum": [],
                        "server": [],
                        "telemetry": [],
                        "rustls-ring": [],
                        "s3-presign": [],
                        "object-store": [],
                        "http-client": [],
                        "http-client-router": [],
                        "http-client-oidc": [],
                        "llm": [],
                        "openapi": [],
                        "openapi-export": [],
                        "openapi-axum": [],
                        "openapi-utoipa": [],
                        "openapi-schemars": [],
                        "openapi-scalar": [],
                        "sqlite": [],
                        "postgres": [],
                        "mcp-gateway": [],
                        "ledger": [],
                        "notify": [],
                        "notify-http": [],
                        "payment": [],
                        "workflow": [],
                        "dotenv": [],
                        "toml": [],
                        "testing": [],
                        "_internal": []
                    }
                }]
            }"#,
        );
        let runs = build_root_feature_matrix(&meta).expect("matrix builds");
        let labels: Vec<String> = runs.iter().map(FeatureRun::label).collect();

        assert_eq!(
            labels.first().map(String::as_str),
            Some("svrkit --no-default-features")
        );
        assert_eq!(labels.get(1).map(String::as_str), Some("svrkit (default)"));
        for expected in [
            "svrkit --no-default-features --features http",
            "svrkit --no-default-features --features runtime,money",
            "svrkit --no-default-features --features toml,dotenv",
            "svrkit --no-default-features --features telemetry,rustls-ring",
            "svrkit --no-default-features --features s3-presign,object-store",
            "svrkit --no-default-features --features http-client,http-client-router,http-client-oidc",
            "svrkit --no-default-features --features llm,http-client-router",
            "svrkit --no-default-features --features notify,notify-http",
            "svrkit --no-default-features --features mcp-gateway,testing",
            "svrkit --no-default-features --features outbox,sqlite",
            "svrkit --no-default-features --features outbox,postgres",
            "svrkit --no-default-features --features iam-access,iam-identity,iam,iam-password",
            "svrkit --no-default-features --features iam-access,axum",
            "svrkit --no-default-features --features iam,axum",
            "svrkit --no-default-features --features iam-identity,sqlite",
            "svrkit --no-default-features --features iam-access,sqlite",
            "svrkit --no-default-features --features iam,sqlite",
            "svrkit --no-default-features --features iam-access,postgres",
            "svrkit --no-default-features --features iam,postgres",
            "svrkit --no-default-features --features ledger,payment,workflow,sqlite",
            "svrkit --no-default-features --features ledger,payment,workflow,postgres",
        ] {
            assert!(
                labels.contains(&expected.to_owned()),
                "missing root matrix run `{expected}`"
            );
        }
        assert!(!labels.iter().any(|l| l.contains("_internal")));

        // Undeclared public feature must fail closed so new features cannot silently bypass matrix.
        let uncovered_meta = parse_meta(
            r#"{
                "workspace_members": ["id-root"],
                "packages": [{
                    "id": "id-root",
                    "name": "svrkit",
                    "features": {
                        "default": ["server"],
                        "runtime": [], "money": [], "outbox": [], "http": [],
                        "iam-access": [], "iam-identity": [], "iam": [], "iam-password": [],
                        "axum": [], "server": [], "telemetry": [], "rustls-ring": [],
                        "s3-presign": [], "object-store": [],
                        "http-client": [], "http-client-router": [], "http-client-oidc": [],
                        "llm": [], "openapi": [], "openapi-export": [], "openapi-axum": [],
                        "openapi-utoipa": [], "openapi-schemars": [], "openapi-scalar": [],
                        "sqlite": [], "postgres": [], "mcp-gateway": [],
                        "ledger": [], "notify": [], "notify-http": [],
                        "payment": [], "workflow": [], "dotenv": [], "toml": [],
                        "testing": [],
                        "untracked-feature": []
                    }
                }]
            }"#,
        );
        let uncovered_err = build_root_feature_matrix(&uncovered_meta)
            .expect_err("must reject uncovered public feature");
        assert!(uncovered_err.contains("untracked-feature"));

        let subcrate_labels: Vec<String> = build_subcrate_no_default_matrix()
            .iter()
            .map(FeatureRun::label)
            .collect();
        assert_eq!(
            subcrate_labels.first().map(String::as_str),
            Some("svrkit-core,svrkit-http,svrkit-config,svrkit-runtime --no-default-features")
        );
        for expected in [
            "svrkit-iam,svrkit-ledger,svrkit-notify,svrkit-payment,svrkit-workflow,svrkit-llm,svrkit-mcp-gateway --no-default-features",
            "svrkit-object-store,svrkit-openapi,svrkit-http-client,svrkit-axum,svrkit-db --no-default-features",
            "svrkit-testing,svrkit-server --no-default-features",
            "svrkit-db --no-default-features --features sqlite",
            "svrkit-db --no-default-features --features postgres",
            "svrkit-notify --no-default-features --features http",
            "svrkit-ledger --no-default-features --features sqlite,testing",
            "svrkit-ledger --no-default-features --features postgres,testing",
            "svrkit-payment --no-default-features --features sqlite,testing",
            "svrkit-payment --no-default-features --features postgres,testing",
            "svrkit-workflow --no-default-features --features sqlite,testing",
            "svrkit-workflow --no-default-features --features postgres,testing",
            "svrkit-iam --no-default-features --features access",
            "svrkit-iam --no-default-features --features identity",
            "svrkit-iam --no-default-features --features password",
            "svrkit-iam --no-default-features --features access,identity,testing",
            "svrkit-iam --no-default-features --features identity,tower",
            "svrkit-llm --no-default-features --features http-client",
            "svrkit-mcp-gateway --no-default-features --features axum",
            "svrkit-openapi --no-default-features --features axum",
            "svrkit-http-client --no-default-features --features router",
            "svrkit-http-client --no-default-features --features oidc",
            "svrkit-runtime --no-default-features --features telemetry",
            "svrkit-runtime --no-default-features --features rustls-ring",
        ] {
            assert!(
                subcrate_labels.contains(&expected.to_owned()),
                "missing sub-crate matrix run `{expected}`"
            );
        }
    }

    #[test]
    fn doctest_and_compatibility_parsers_reject_silent_zero_and_missing_suites() {
        let doctest_ok = "\
running 6 tests
test crates/kernel/core/src/lib.rs - a (line 1) ... ok
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.10s

running 5 tests
test crates/infra/axum/src/lib.rs - b (line 2) ... ok (compile)
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
";
        let summary = verify_min_passed("doctests", doctest_ok, MIN_DOCTEST_COUNT)
            .expect("11 doctests >= 10");
        assert_eq!(summary.passed, 11);
        assert_eq!(summary.ignored, 1);

        let doctest_too_few =
            "test result: ok. 9 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("doctests", doctest_too_few, MIN_DOCTEST_COUNT).is_err());

        let compat_ok = "\
running 3 tests
test sport_contracts::problem_shape ... ok
test sport_contracts::auth_cookie ... ok
test tproject_contracts::cursor_and_sse ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let compat = verify_compatibility_output(compat_ok).expect("both contract suites non-zero");
        assert_eq!(compat.summary.passed, 3);
        assert_eq!(
            compat.suite_counts,
            vec![("sport_contracts", 2), ("tproject_contracts", 1)]
        );

        let compat_missing_tproject = "\
running 2 tests
test sport_contracts::only_one ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        assert!(verify_compatibility_output(compat_missing_tproject).is_err());

        let compat_zero = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n";
        assert!(verify_compatibility_output(compat_zero).is_err());

        let iam_ok = "\
running 8 tests
test access_contracts::club_relation_global_isolation_revocation_and_oauth ... ok
test access_contracts::delegation_intersection_and_negative_bounds ... ok
test identity_contracts::identity_binding_verify_and_watermark_cutoff ... ok
test combined_iam_contracts::verified_oauth_identity_flows_into_club_access ... ok
test password_contracts::argon2id_explicit_salt_bounds_and_redacted_debug ... ok
test account_and_execution_contracts::account_lifecycle_task_lease_and_audit_record ... ok
test iam_axum_contracts::axum_identity_auth_and_error_projection ... ok
test iam_sqlite_contracts::sqlite_iam_account_session_and_rfc9700_rotation ... ok
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let iam = verify_iam_contracts_output(iam_ok).expect("all iam contract suites non-zero");
        assert_eq!(iam.summary.passed, 8);
        assert_eq!(iam.suite_counts.len(), 7);
        assert!(verify_iam_contracts_output(compat_zero).is_err());
        let iam_missing_pw = "\
test access_contracts::a ... ok
test identity_contracts::b ... ok
test combined_iam_contracts::c ... ok
test result: ok. 3 passed; 0 failed; 0 ignored;
";
        assert!(verify_iam_contracts_output(iam_missing_pw).is_err());

        let pg_six =
            "test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("postgres", pg_six, MIN_PG_IGNORED_TESTS).is_ok());

        let pg_failed =
            "test result: FAILED. 5 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n";
        assert!(verify_min_passed("postgres", pg_failed, MIN_PG_IGNORED_TESTS).is_err());
    }

    #[test]
    fn workspace_test_sections_pair_stderr_targets_with_stdout_summaries() {
        let stderr = "\
   Compiling svrkit v0.4.0
    Finished `test` profile
     Running unittests src/lib.rs (target/debug/deps/svrkit-111)
     Running tests/compatibility/main.rs (target/debug/deps/compatibility-222)
     Running tests/iam_contracts.rs (target/debug/deps/iam_contracts-333)
     Running tests/integration.rs (target/debug/deps/integration-444)
";
        let stdout = "\
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;

running 2 tests
test sport_contracts::a ... ok
test tproject_contracts::b ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;

running 1 test
test access_contracts::a ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;

running 1 test
test integration_smoke ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;
";
        let sections =
            parse_workspace_test_sections(stdout, stderr).expect("sections parse cleanly");
        assert_eq!(sections.len(), 4);

        let compat_sec = extract_integration_target_section(&sections, "compatibility")
            .expect("compatibility section");
        let compat = verify_compatibility_output(compat_sec).expect("compat ok");
        assert_eq!(compat.summary.passed, 2);

        let int_sec = extract_integration_target_section(&sections, "integration")
            .expect("integration section");
        let int_sum = verify_min_passed("integration", int_sec, 1).expect("int ok");
        assert_eq!(int_sum.passed, 1);

        assert!(extract_integration_target_section(&sections, "missing").is_err());

        // Count mismatch between stderr Running banners and stdout test results must fail closed.
        assert!(
            parse_workspace_test_sections(stdout, "     Running tests/only_one.rs (x)\n").is_err()
        );

        // Duplicate target descriptor must fail closed.
        let dup = vec![
            TestTargetSection {
                descriptor: "tests/integration.rs".to_owned(),
                stdout: "test result: ok. 1 passed; 0 failed; 0 ignored;\n".to_owned(),
            },
            TestTargetSection {
                descriptor: "tests/integration/main.rs".to_owned(),
                stdout: "test result: ok. 1 passed; 0 failed; 0 ignored;\n".to_owned(),
            },
        ];
        assert!(extract_integration_target_section(&dup, "integration").is_err());
    }
}
