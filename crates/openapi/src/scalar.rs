//! Optional offline CSP-safe Axum Scalar API Reference UI routes (zero public CDN default,
//! zero inline `<script>` execution, zero dependency on `svrkit-web`).

use axum::Router;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::get;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::axum_route::{
    HEADER_NOSNIFF, OpenApiRouteError, openapi_audited_router, openapi_router_with_policy,
    validate_static_route_path,
};
use crate::model::{OpenApiAuditError, OpenApiAuditPolicy, PublicOpenApiPath, SecurityAuditError};
use svrkit_core::to_canonical_json;

/// Default self-hosted root-relative path for the Scalar browser bundle (offline, CSP `script-src 'self'`).
pub const DEFAULT_SCALAR_SCRIPT_URL: &str = "/_openapi/scalar.js";

/// Default HTML document title for Scalar API Reference pages.
pub const DEFAULT_SCALAR_TITLE: &str = "API Reference";

/// Configuration or route mounting error for Scalar UI endpoints.
#[derive(Debug, Error)]
pub enum ScalarConfigError {
    /// Provided URL or mount path is empty, unsafe, or contains invalid characters.
    #[error("invalid Scalar {field} `{value}`: {reason}")]
    InvalidSetting {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    /// `docs_path` and `spec_path` collide on the same route.
    #[error("Scalar docs path `{path}` must not equal OpenAPI spec path")]
    CollidingRoutePaths { path: String },
    /// Local relative `config.spec_url` does not match the mounted `spec_path`.
    #[error(
        "Scalar `config.spec_url` (`{spec_url}`) does not match mounted `spec_path` (`{spec_path}`)"
    )]
    MismatchedSpecUrl { spec_url: String, spec_path: String },
    /// Custom configuration must be a JSON object.
    #[error("Scalar custom configuration must be a JSON object")]
    CustomConfigNotObject,
    /// OpenAPI document failed structural audit at assembly time.
    #[error(transparent)]
    InvalidDocument(#[from] OpenApiAuditError),
    /// OpenAPI document failed security closure audit at assembly time.
    #[error(transparent)]
    SecurityAudit(#[from] SecurityAuditError),
    /// Failed to serialize JSON configuration or canonical OpenAPI document.
    #[error("failed to serialize Scalar JSON payload: {0}")]
    Serialize(#[from] serde_json::Error),
}

impl From<OpenApiRouteError> for ScalarConfigError {
    fn from(err: OpenApiRouteError) -> Self {
        match err {
            OpenApiRouteError::InvalidPath { path, reason } => Self::InvalidSetting {
                field: "spec_path",
                value: path,
                reason,
            },
            OpenApiRouteError::InvalidDocument(audit) => Self::InvalidDocument(audit),
            OpenApiRouteError::SecurityAudit(sec) => Self::SecurityAudit(sec),
            OpenApiRouteError::Serialize(ser) => Self::Serialize(ser),
        }
    }
}

/// Flat dual-class configuration for mounting a CSP-safe Scalar API Reference UI endpoint.
///
/// Defaults to [`DEFAULT_SCALAR_SCRIPT_URL`] (`/_openapi/scalar.js`) with zero external CDN
/// dependency and zero inline `<script>` execution. Call [`Self::validate`] (invoked
/// automatically by [`render_scalar_html`]) after mutating fields.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarConfig {
    /// HTML `<title>` of the rendered Scalar page.
    pub title: String,
    /// OpenAPI specification URL (safe root-relative path or `https://` URL).
    pub spec_url: String,
    /// Scalar JavaScript bundle URL (safe root-relative path or `https://` URL).
    pub script_url: String,
    /// Optional Scalar theme name (e.g. `"default"`, `"moon"`, `"purple"`).
    pub theme: Option<String>,
    /// Optional additional Scalar configuration fields (must be a JSON object).
    pub custom_configuration: Option<Value>,
}

impl Default for ScalarConfig {
    fn default() -> Self {
        Self {
            title: DEFAULT_SCALAR_TITLE.to_owned(),
            spec_url: "/openapi.json".to_owned(),
            script_url: DEFAULT_SCALAR_SCRIPT_URL.to_owned(),
            theme: None,
            custom_configuration: None,
        }
    }
}

impl ScalarConfig {
    /// Creates a validated [`ScalarConfig`] pointing at `spec_url` (for example `"/openapi.json"`).
    ///
    /// `spec_url` must be a safe root-relative path starting with `/` (never `//`) or an explicit
    /// `https://` URL.
    pub fn try_new(spec_url: impl AsRef<str>) -> Result<Self, ScalarConfigError> {
        let raw = spec_url.as_ref();
        validate_safe_url_or_path("spec_url", raw)?;
        Ok(Self {
            spec_url: raw.to_owned(),
            ..Self::default()
        })
    }

    /// Validates `spec_url`, `script_url`, and `custom_configuration` invariants.
    pub fn validate(&self) -> Result<(), ScalarConfigError> {
        validate_safe_url_or_path("spec_url", &self.spec_url)?;
        validate_safe_url_or_path("script_url", &self.script_url)?;
        if let Some(cfg) = &self.custom_configuration
            && !cfg.is_object()
        {
            return Err(ScalarConfigError::CustomConfigNotObject);
        }
        Ok(())
    }
}

impl svrkit_core::config::ValidateConfig for ScalarConfig {
    fn validate(&self, issues: &mut svrkit_core::config::ConfigIssues) {
        if let Err(err) = validate_safe_url_or_path("spec_url", &self.spec_url) {
            issues.push("scalar.spec_url", err.to_string());
        }
        if let Err(err) = validate_safe_url_or_path("script_url", &self.script_url) {
            issues.push("scalar.script_url", err.to_string());
        }
        if let Some(cfg) = &self.custom_configuration
            && !cfg.is_object()
        {
            issues.push(
                "scalar.custom_configuration",
                "custom_configuration must be a JSON object",
            );
        }
    }
}

/// Renders a CSP-compliant HTML5 page (`script-src 'self'`, zero inline `<script>` execution)
/// that mounts Scalar API Reference using declarative `data-url` and `data-configuration`
/// attributes on a single external `<script src="...">` tag.
pub fn render_scalar_html(config: &ScalarConfig) -> Result<String, ScalarConfigError> {
    config.validate()?;
    let mut scalar_opts = match &config.custom_configuration {
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err(ScalarConfigError::CustomConfigNotObject),
        None => Map::new(),
    };
    scalar_opts.insert("url".to_owned(), Value::String(config.spec_url.clone()));
    if let Some(theme) = &config.theme {
        scalar_opts.insert("theme".to_owned(), Value::String(theme.clone()));
    }

    let opts_json = to_canonical_json(&Value::Object(scalar_opts))?;
    let safe_opts_attr = escape_html(&opts_json);
    let safe_title = escape_html(&config.title);
    let safe_script_url = escape_html(&config.script_url);
    let safe_spec_url = escape_html(&config.spec_url);

    Ok(format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
</head>
<body>
  <script id="api-reference" data-url="{safe_spec_url}" data-configuration="{safe_opts_attr}" src="{safe_script_url}"></script>
</body>
</html>
"#
    ))
}

/// Creates an Axum [`Router`] serving only the CSP-compliant Scalar UI HTML page at `docs_path`.
///
/// Generic over application state `S` so it merges directly into stateful or stateless Axum routers
/// without depending on `svrkit-web`.
pub fn scalar_ui_router<S>(
    docs_path: &str,
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    validate_route_path("docs_path", docs_path)?;
    let csp = build_csp_header(&config);
    let html = Bytes::from(render_scalar_html(&config)?);
    Ok(Router::new().route(
        docs_path,
        get(move || {
            let html = html.clone();
            let csp = csp.clone();
            async move { html_response(html, csp) }
        }),
    ))
}

/// Creates an Axum [`Router`] serving BOTH:
/// - `GET {spec_path}` returning deterministic canonical OpenAPI JSON (`application/json`),
///   audited once at assembly time with [`crate::audit_openapi_31`]
/// - `GET {docs_path}` returning the CSP-compliant Scalar UI HTML page (`text/html`)
///
/// Fails closed if `config.spec_url` is a root-relative path that differs from `spec_path`.
pub fn scalar_docs_router<S>(
    docs_path: &str,
    spec_path: &str,
    doc: &Value,
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    scalar_docs_router_with_policy(
        docs_path,
        spec_path,
        doc,
        &OpenApiAuditPolicy::default(),
        config,
    )
}

/// Creates an Axum [`Router`] serving both the Scalar UI HTML page at `docs_path` and an
/// assembly-time audited OpenAPI 3.1 / 3.2 JSON endpoint at `spec_path` governed by `policy`.
///
/// Fails closed if `config.spec_url` is a root-relative path that differs from `spec_path`.
pub fn scalar_docs_router_with_policy<S>(
    docs_path: &str,
    spec_path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    build_scalar_docs_router(docs_path, spec_path, doc, policy, None, config)
}

/// Creates an Axum [`Router`] serving both the Scalar UI HTML page at `docs_path` and an
/// assembly-time audited OpenAPI 3.1 / 3.2 JSON endpoint at `spec_path`, running BOTH structural
/// auditing ([`crate::audit_openapi_31_with_policy`]) and security closure verification
/// ([`crate::audit_security_closure`]) against `public_paths`.
///
/// Fails closed if `config.spec_url` is a root-relative path that differs from `spec_path`, or if
/// either structural or security closure auditing fails.
pub fn scalar_audited_docs_router<S>(
    docs_path: &str,
    spec_path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
    public_paths: &[PublicOpenApiPath],
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    build_scalar_docs_router(
        docs_path,
        spec_path,
        doc,
        policy,
        Some(public_paths),
        config,
    )
}

fn build_scalar_docs_router<S>(
    docs_path: &str,
    spec_path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
    public_paths: Option<&[PublicOpenApiPath]>,
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    validate_route_path("docs_path", docs_path)?;
    validate_route_path("spec_path", spec_path)?;
    if docs_path == spec_path {
        return Err(ScalarConfigError::CollidingRoutePaths {
            path: docs_path.to_owned(),
        });
    }
    config.validate()?;
    validate_spec_url_matches_route(&config.spec_url, spec_path)?;

    let ui_router = scalar_ui_router::<S>(docs_path, config)?;
    let spec_router = match public_paths {
        Some(allowlist) => openapi_audited_router::<S>(spec_path, doc, policy, allowlist)?,
        None => openapi_router_with_policy::<S>(spec_path, doc, policy)?,
    };

    Ok(ui_router.merge(spec_router))
}

/// Ensures local root-relative `spec_url` matches the mounted `spec_path` so Scalar UI cannot
/// silently 404 due to route/config drift. Explicit `https://` URLs (e.g. behind a reverse proxy
/// prefix) are permitted as-is.
fn validate_spec_url_matches_route(
    spec_url: &str,
    spec_path: &str,
) -> Result<(), ScalarConfigError> {
    if spec_url.starts_with('/') {
        let path_part = spec_url.split(['?', '#']).next().unwrap_or(spec_url);
        if path_part != spec_path {
            return Err(ScalarConfigError::MismatchedSpecUrl {
                spec_url: spec_url.to_owned(),
                spec_path: spec_path.to_owned(),
            });
        }
    }
    Ok(())
}

fn build_csp_header(config: &ScalarConfig) -> HeaderValue {
    let script_src = match extract_https_origin(&config.script_url) {
        Some(origin) => format!("'self' {origin}"),
        None => "'self'".to_owned(),
    };
    let connect_src = match extract_https_origin(&config.spec_url) {
        Some(origin) => format!("'self' {origin}"),
        None => "'self'".to_owned(),
    };
    let raw = format!(
        "default-src 'self'; script-src {script_src}; connect-src {connect_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    );
    HeaderValue::from_str(&raw).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
    })
}

fn extract_https_origin(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    Some(format!("https://{authority}"))
}

fn html_response(body: Bytes, csp: HeaderValue) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (HEADER_NOSNIFF, HeaderValue::from_static("nosniff")),
            (CONTENT_SECURITY_POLICY, csp),
        ],
        body,
    )
}

fn validate_route_path(field: &'static str, path: &str) -> Result<(), ScalarConfigError> {
    validate_static_route_path(path).map_err(|reason| ScalarConfigError::InvalidSetting {
        field,
        value: path.to_owned(),
        reason,
    })
}

/// Strictly allows ONLY:
/// - Safe root-relative paths starting with `/` (never protocol-relative `//` or `/\`)
/// - Explicit `https://` URLs with a valid non-empty authority (no userinfo)
///
/// Unconditionally rejects `javascript:`, `data:`, `vbscript:`, `http:`, protocol-relative `//`,
/// control characters, whitespace, backslashes, quotes (`"`, `'`, `` ` ``), and `<`/`>` injection.
fn validate_safe_url_or_path(field: &'static str, value: &str) -> Result<(), ScalarConfigError> {
    let reject = |reason: &'static str| ScalarConfigError::InvalidSetting {
        field,
        value: value.to_owned(),
        reason,
    };

    if value.is_empty() || value.trim() != value {
        return Err(reject(
            "value must be non-empty without surrounding whitespace",
        ));
    }
    if value.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '\\')
    }) {
        return Err(reject(
            "value must not contain control, whitespace, quote, angle-bracket, or backslash characters",
        ));
    }

    if let Some(rest) = value.strip_prefix('/') {
        if rest.starts_with('/') {
            return Err(reject("protocol-relative `//` URLs are forbidden"));
        }
        let path_part = value.split(['?', '#']).next().unwrap_or(value);
        if path_part.contains("//") {
            return Err(reject("path must not contain empty segments (`//`)"));
        }
        return Ok(());
    }

    if let Some(rest) = value.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(reject("https:// URL must contain a non-empty host"));
        }
        if authority.contains('@') {
            return Err(reject("https:// URL must not contain userinfo"));
        }
        if !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(reject("https:// URL contains invalid host characters"));
        }
        return Ok(());
    }

    Err(reject(
        "value must be a root-relative path starting with `/` (not `//`) or an explicit `https://` URL",
    ))
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}
