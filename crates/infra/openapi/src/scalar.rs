//! Optional Axum Scalar API Reference UI routes (zero dependency on `svrkit-server`).

use axum::Router;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::get;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::axum_route::{
    HEADER_NOSNIFF, OpenApiRouteError, openapi_router_with_policy, validate_static_route_path,
};
use crate::canonical_json::to_canonical_json;
use crate::model::{OpenApiAuditError, OpenApiAuditPolicy};

/// Default Scalar browser bundle CDN URL.
pub const DEFAULT_SCALAR_CDN_URL: &str = "https://cdn.jsdelivr.net/npm/@scalar/api-reference";

/// Default HTML document title for Scalar API Reference pages.
pub const DEFAULT_SCALAR_TITLE: &str = "API Reference";

/// Configuration or route mounting error for Scalar UI endpoints.
#[derive(Debug, Error)]
pub enum ScalarConfigError {
    /// Provided URL or mount path is empty or contains invalid characters.
    #[error("invalid Scalar {field} `{value}`: {reason}")]
    InvalidSetting {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    /// `docs_path` and `spec_path` collide on the same route.
    #[error("Scalar docs path `{path}` must not equal OpenAPI spec path")]
    CollidingRoutePaths { path: String },
    /// Custom configuration must be a JSON object.
    #[error("Scalar custom configuration must be a JSON object")]
    CustomConfigNotObject,
    /// OpenAPI document failed structural audit at assembly time.
    #[error(transparent)]
    InvalidDocument(#[from] OpenApiAuditError),
    /// Failed to serialize JSON configuration or canonical OpenAPI document.
    #[error("failed to serialize Scalar JSON payload: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Data configuration for mounting a Scalar API Reference UI endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarConfig {
    title: String,
    spec_url: String,
    cdn_url: String,
    theme: Option<String>,
    custom_configuration: Option<Value>,
}

impl ScalarConfig {
    /// Creates a validated [`ScalarConfig`] pointing at `spec_url` (for example `"/openapi.json"`).
    pub fn new(spec_url: impl AsRef<str>) -> Result<Self, ScalarConfigError> {
        let raw = spec_url.as_ref();
        validate_safe_url_or_path("spec_url", raw)?;
        Ok(Self {
            title: DEFAULT_SCALAR_TITLE.to_owned(),
            spec_url: raw.to_owned(),
            cdn_url: DEFAULT_SCALAR_CDN_URL.to_owned(),
            theme: None,
            custom_configuration: None,
        })
    }

    /// Sets the HTML `<title>` of the rendered Scalar page.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Overrides the Scalar JavaScript bundle URL (e.g. for self-hosted assets).
    pub fn with_cdn_url(mut self, cdn_url: impl AsRef<str>) -> Result<Self, ScalarConfigError> {
        let raw = cdn_url.as_ref();
        validate_safe_url_or_path("cdn_url", raw)?;
        self.cdn_url = raw.to_owned();
        Ok(self)
    }

    /// Sets an optional Scalar theme name (e.g. `"default"`, `"moon"`, `"purple"`).
    #[must_use]
    pub fn with_theme(mut self, theme: impl Into<String>) -> Self {
        self.theme = Some(theme.into());
        self
    }

    /// Merges additional Scalar configuration fields (must be a JSON object).
    pub fn with_configuration(mut self, config: Value) -> Result<Self, ScalarConfigError> {
        if !config.is_object() {
            return Err(ScalarConfigError::CustomConfigNotObject);
        }
        self.custom_configuration = Some(config);
        Ok(self)
    }

    /// Returns the configured OpenAPI specification URL.
    #[must_use]
    pub fn spec_url(&self) -> &str {
        &self.spec_url
    }

    /// Returns the configured page title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the configured Scalar script URL.
    #[must_use]
    pub fn cdn_url(&self) -> &str {
        &self.cdn_url
    }
}

/// Renders a self-contained HTML5 page that mounts Scalar API Reference for `config`.
///
/// Escapes HTML entities in title/attributes and escapes `</` sequences inside inline JSON so
/// untrusted configuration strings cannot break out of `<script>` tags.
pub fn render_scalar_html(config: &ScalarConfig) -> Result<String, ScalarConfigError> {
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
    let safe_opts_json = escape_inline_script_json(&opts_json);
    let safe_title = escape_html(&config.title);
    let safe_cdn = escape_html(&config.cdn_url);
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
  <script id="api-reference" data-url="{safe_spec_url}" data-configuration="{safe_attr_json}"></script>
  <script>
    document.getElementById('api-reference').dataset.configuration = JSON.stringify({safe_opts_json});
  </script>
  <script src="{safe_cdn}"></script>
</body>
</html>
"#,
        safe_attr_json = escape_html(&opts_json),
    ))
}

/// Creates an Axum [`Router`] serving only the Scalar UI HTML page at `docs_path`.
///
/// Generic over application state `S` so it merges directly into stateful or stateless Axum routers
/// without depending on `svrkit-server`.
pub fn scalar_ui_router<S>(
    docs_path: &str,
    config: ScalarConfig,
) -> Result<Router<S>, ScalarConfigError>
where
    S: Clone + Send + Sync + 'static,
{
    validate_route_path("docs_path", docs_path)?;
    let html = Bytes::from(render_scalar_html(&config)?);
    Ok(Router::new().route(
        docs_path,
        get(move || {
            let html = html.clone();
            async move { html_response(html) }
        }),
    ))
}

/// Creates an Axum [`Router`] serving BOTH:
/// - `GET {spec_path}` returning deterministic canonical OpenAPI JSON (`application/json`),
///   audited once at assembly time with [`crate::audit_openapi_31`]
/// - `GET {docs_path}` returning the Scalar UI HTML page (`text/html`)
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
/// assembly-time audited OpenAPI 3.1 JSON endpoint at `spec_path` governed by `policy`.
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
    validate_route_path("docs_path", docs_path)?;
    validate_route_path("spec_path", spec_path)?;
    if docs_path == spec_path {
        return Err(ScalarConfigError::CollidingRoutePaths {
            path: docs_path.to_owned(),
        });
    }

    let ui_router = scalar_ui_router::<S>(docs_path, config)?;
    let spec_router =
        openapi_router_with_policy::<S>(spec_path, doc, policy).map_err(|err| match err {
            OpenApiRouteError::InvalidPath { path, reason } => ScalarConfigError::InvalidSetting {
                field: "spec_path",
                value: path,
                reason,
            },
            OpenApiRouteError::InvalidDocument(audit) => ScalarConfigError::InvalidDocument(audit),
            OpenApiRouteError::Serialize(ser) => ScalarConfigError::Serialize(ser),
        })?;

    Ok(ui_router.merge(spec_router))
}

fn html_response(body: Bytes) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (HEADER_NOSNIFF, HeaderValue::from_static("nosniff")),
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

fn validate_safe_url_or_path(field: &'static str, value: &str) -> Result<(), ScalarConfigError> {
    if value.trim().is_empty() {
        return Err(ScalarConfigError::InvalidSetting {
            field,
            value: value.to_owned(),
            reason: "value must not be empty",
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ScalarConfigError::InvalidSetting {
            field,
            value: value.to_owned(),
            reason: "value must not contain control characters",
        });
    }
    Ok(())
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

fn escape_inline_script_json(raw: &str) -> String {
    raw.replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}
