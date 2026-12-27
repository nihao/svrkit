//! RFC 9728 OAuth 2.0 Protected Resource Metadata builders, URL/scope/header validators,
//! `WWW-Authenticate` formatters, and optional Axum response / router helpers.

#[cfg(feature = "axum")]
use axum::Router;
#[cfg(feature = "axum")]
use axum::body::{Body, Bytes};
#[cfg(feature = "axum")]
use axum::http::{HeaderValue, StatusCode, header};
#[cfg(feature = "axum")]
use axum::response::{IntoResponse as _, Response};
#[cfg(feature = "axum")]
use axum::routing::get;
use serde::{Deserialize, Deserializer, Serialize};
#[cfg(feature = "axum")]
use svrkit_axum::response::ApiError;
#[cfg(feature = "axum")]
use svrkit_core::ApplicationError;
use svrkit_http::origin::OriginTlsPolicy;
use thiserror::Error;

use crate::policy::AllowedHost;

/// RFC 9728 well-known path prefix for OAuth Protected Resource Metadata.
pub const WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX: &str =
    "/.well-known/oauth-protected-resource";

/// Default OAuth bearer token transport method advertised in RFC 9728 metadata.
pub const DEFAULT_BEARER_METHOD: &str = "header";

/// Validation errors returned when constructing RFC 9728 [`ProtectedResourceMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetadataValidationError {
    #[error("invalid resource URL `{url}`: {reason}")]
    InvalidResourceUrl { url: String, reason: &'static str },
    #[error("at least one authorization server URL is required")]
    EmptyAuthorizationServers,
    #[error("invalid authorization server URL `{url}`: {reason}")]
    InvalidAuthorizationServerUrl { url: String, reason: &'static str },
    #[error("invalid documentation URL `{url}`: {reason}")]
    InvalidDocumentationUrl { url: String, reason: &'static str },
    #[error("bearer_methods_supported cannot be empty")]
    EmptyBearerMethods,
    #[error("invalid bearer method `{method}`")]
    InvalidBearerMethod { method: String },
    #[error("invalid OAuth scope `{scope}`")]
    InvalidScope { scope: String },
    #[error("invalid resource_name: must be non-empty printable text without control characters")]
    InvalidResourceName,
    #[error("header-unsafe value: {0}")]
    HeaderSafety(#[from] HeaderSafetyError),
}

/// Validation errors returned when formatting RFC 6750 / RFC 9728 `WWW-Authenticate` headers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HeaderSafetyError {
    #[error("resource_metadata URL contains unsafe header characters")]
    UnsafeMetadataUrl,
    #[error("OAuth error code contains unsafe header characters")]
    UnsafeErrorCode,
    #[error("OAuth scope parameter contains unsafe header characters")]
    UnsafeScopeValue,
}

/// Validated RFC 9728 OAuth 2.0 Protected Resource Metadata document.
///
/// Supports both root-level resources (`https://api.example.com`) and path-bearing resources
/// (`https://api.example.com/mcp`, `https://api.example.com/v1/mcp`), deriving the exact RFC 9728
/// §3.1 well-known path (`/.well-known/oauth-protected-resource[/<resource-path>]`) and full
/// `resource_metadata` URL for `WWW-Authenticate: Bearer` challenges.
///
/// Invariants are enforced at construction and deserialization time (`SK-AR-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource_documentation: Option<String>,
    #[serde(skip)]
    well_known_path: String,
    #[serde(skip)]
    resource_metadata_url: String,
}

#[derive(Deserialize)]
struct RawProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    #[serde(default)]
    bearer_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    scopes_supported: Vec<String>,
    #[serde(default)]
    resource_name: Option<String>,
    #[serde(default)]
    resource_documentation: Option<String>,
}

impl<'de> Deserialize<'de> for ProtectedResourceMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawProtectedResourceMetadata::deserialize(deserializer)?;
        let mut builder = Self::builder(raw.resource)
            .with_tls_policy(OriginTlsPolicy::AllowHttp)
            .with_authorization_servers(raw.authorization_servers)
            .with_scopes(raw.scopes_supported);
        if let Some(methods) = raw.bearer_methods_supported {
            builder = builder.with_bearer_methods(methods);
        }
        if let Some(name) = raw.resource_name {
            builder = builder.with_resource_name(name);
        }
        if let Some(doc) = raw.resource_documentation {
            builder = builder.with_resource_documentation(doc);
        }
        builder.build().map_err(serde::de::Error::custom)
    }
}

impl ProtectedResourceMetadata {
    /// Starts a validated builder for an RFC 9728 protected resource metadata document.
    #[must_use]
    pub fn builder(resource: impl Into<String>) -> ProtectedResourceMetadataBuilder {
        ProtectedResourceMetadataBuilder::new(resource)
    }

    /// Returns the canonical RFC 8707 / RFC 9728 `resource` URI.
    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// Returns the configured OAuth 2.0 authorization server issuer URLs.
    #[must_use]
    pub fn authorization_servers(&self) -> &[String] {
        &self.authorization_servers
    }

    /// Returns the supported OAuth bearer transport methods (defaults to `["header"]`).
    #[must_use]
    pub fn bearer_methods_supported(&self) -> &[String] {
        &self.bearer_methods_supported
    }

    /// Returns the optional advertised OAuth scopes.
    #[must_use]
    pub fn scopes_supported(&self) -> &[String] {
        &self.scopes_supported
    }

    /// Returns the optional human-readable resource name.
    #[must_use]
    pub fn resource_name(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// Returns the optional documentation URL.
    #[must_use]
    pub fn resource_documentation(&self) -> Option<&str> {
        self.resource_documentation.as_deref()
    }

    /// Returns the RFC 9728 §3.1 well-known route path for this resource.
    #[must_use]
    pub fn well_known_path(&self) -> &str {
        &self.well_known_path
    }

    /// Returns the full RFC 9728 `resource_metadata` URL advertised in `WWW-Authenticate` headers.
    #[must_use]
    pub fn resource_metadata_url(&self) -> &str {
        &self.resource_metadata_url
    }

    /// Builds the baseline `WWW-Authenticate: Bearer resource_metadata="..."` header string.
    pub fn www_authenticate_header(&self) -> Result<String, HeaderSafetyError> {
        build_www_authenticate_bearer(self.resource_metadata_url(), None, None)
    }
}

/// Builder for validated RFC 9728 [`ProtectedResourceMetadata`].
#[derive(Debug, Clone)]
pub struct ProtectedResourceMetadataBuilder {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<String>,
    scopes_supported: Vec<String>,
    resource_name: Option<String>,
    resource_documentation: Option<String>,
    tls_policy: OriginTlsPolicy,
}

impl ProtectedResourceMetadataBuilder {
    /// Creates a builder defaulting to [`OriginTlsPolicy::RequireHttps`] and
    /// `bearer_methods_supported = ["header"]`.
    #[must_use]
    pub fn new(resource: impl Into<String>) -> Self {
        Self {
            resource: resource.into(),
            authorization_servers: Vec::new(),
            bearer_methods_supported: vec![DEFAULT_BEARER_METHOD.to_owned()],
            scopes_supported: Vec::new(),
            resource_name: None,
            resource_documentation: None,
            tls_policy: OriginTlsPolicy::RequireHttps,
        }
    }

    /// Sets the [`OriginTlsPolicy`] enforced on `resource`, `authorization_servers`, and
    /// `resource_documentation` URLs (default: [`OriginTlsPolicy::RequireHttps`]).
    #[must_use]
    pub const fn with_tls_policy(mut self, policy: OriginTlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Appends an OAuth 2.0 authorization server issuer URL.
    #[must_use]
    pub fn with_authorization_server(mut self, issuer: impl Into<String>) -> Self {
        self.authorization_servers.push(issuer.into());
        self
    }

    /// Sets all OAuth 2.0 authorization server issuer URLs.
    #[must_use]
    pub fn with_authorization_servers<I, S>(mut self, issuers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.authorization_servers = issuers.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides `bearer_methods_supported` (default: `["header"]`).
    #[must_use]
    pub fn with_bearer_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.bearer_methods_supported = methods.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `scopes_supported`.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes_supported = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets optional human-readable `resource_name`.
    #[must_use]
    pub fn with_resource_name(mut self, name: impl Into<String>) -> Self {
        self.resource_name = Some(name.into());
        self
    }

    /// Sets optional `resource_documentation` URL.
    #[must_use]
    pub fn with_resource_documentation(mut self, url: impl Into<String>) -> Self {
        self.resource_documentation = Some(url.into());
        self
    }

    /// Validates all URLs, scopes, bearer methods, and header safety, returning an immutable
    /// [`ProtectedResourceMetadata`].
    pub fn build(self) -> Result<ProtectedResourceMetadata, MetadataValidationError> {
        let parsed_resource =
            parse_clean_http_url(&self.resource, self.tls_policy, true).map_err(|reason| {
                MetadataValidationError::InvalidResourceUrl {
                    url: self.resource.clone(),
                    reason,
                }
            })?;

        if self.authorization_servers.is_empty() {
            return Err(MetadataValidationError::EmptyAuthorizationServers);
        }
        let mut auth_servers = Vec::with_capacity(self.authorization_servers.len());
        for raw in &self.authorization_servers {
            let parsed = parse_clean_http_url(raw, self.tls_policy, false).map_err(|reason| {
                MetadataValidationError::InvalidAuthorizationServerUrl {
                    url: raw.clone(),
                    reason,
                }
            })?;
            auth_servers.push(parsed.canonical);
        }

        if self.bearer_methods_supported.is_empty() {
            return Err(MetadataValidationError::EmptyBearerMethods);
        }
        let mut bearer_methods = Vec::with_capacity(self.bearer_methods_supported.len());
        for method in &self.bearer_methods_supported {
            if !is_valid_bearer_method(method) {
                return Err(MetadataValidationError::InvalidBearerMethod {
                    method: method.clone(),
                });
            }
            bearer_methods.push(method.clone());
        }

        let mut scopes = Vec::with_capacity(self.scopes_supported.len());
        for scope in &self.scopes_supported {
            if !is_valid_scope_token(scope) {
                return Err(MetadataValidationError::InvalidScope {
                    scope: scope.clone(),
                });
            }
            scopes.push(scope.clone());
        }

        let resource_name = match self.resource_name {
            Some(name) => {
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(MetadataValidationError::InvalidResourceName);
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };

        let resource_documentation = match self.resource_documentation {
            Some(doc_url) => {
                let parsed =
                    parse_clean_http_url(&doc_url, self.tls_policy, false).map_err(|reason| {
                        MetadataValidationError::InvalidDocumentationUrl {
                            url: doc_url.clone(),
                            reason,
                        }
                    })?;
                Some(parsed.canonical)
            }
            None => None,
        };

        let well_known_path = derive_well_known_path(&parsed_resource.path);
        let resource_metadata_url = format!("{}{}", parsed_resource.origin, well_known_path);

        let _ = build_www_authenticate_bearer(&resource_metadata_url, None, None)?;

        Ok(ProtectedResourceMetadata {
            resource: parsed_resource.canonical,
            authorization_servers: auth_servers,
            bearer_methods_supported: bearer_methods,
            scopes_supported: scopes,
            resource_name,
            resource_documentation,
            well_known_path,
            resource_metadata_url,
        })
    }
}

/// Formats a header-safe RFC 6750 / RFC 9728 `WWW-Authenticate: Bearer` challenge string.
///
/// Always includes `resource_metadata="<url>"`. Optionally appends `error="<code_token>"` and
/// `scope="<space-separated-tokens>"` after strictly verifying none of the parameters can inject
/// quotes, backslashes, or control characters (`CR`/`LF`/`NUL`).
pub fn build_www_authenticate_bearer(
    resource_metadata_url: &str,
    error: Option<&str>,
    scope: Option<&str>,
) -> Result<String, HeaderSafetyError> {
    if !is_header_safe_quoted_value(resource_metadata_url)
        || resource_metadata_url.bytes().any(|b| b == b' ')
    {
        return Err(HeaderSafetyError::UnsafeMetadataUrl);
    }

    let mut out = format!(r#"Bearer resource_metadata="{resource_metadata_url}""#);

    if let Some(err_code) = error {
        if err_code.is_empty()
            || !err_code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(HeaderSafetyError::UnsafeErrorCode);
        }
        out.push_str(r#", error=""#);
        out.push_str(err_code);
        out.push('"');
    }

    if let Some(scope_list) = scope {
        if !is_valid_scope_list(scope_list) {
            return Err(HeaderSafetyError::UnsafeScopeValue);
        }
        out.push_str(r#", scope=""#);
        out.push_str(scope_list);
        out.push('"');
    }

    Ok(out)
}

/// Returns `true` when `scope_list` is a non-empty space-separated sequence of valid RFC 6749
/// OAuth scope tokens containing no quotes, backslashes, or control characters.
#[must_use]
pub fn is_valid_scope_list(scope_list: &str) -> bool {
    if scope_list.is_empty()
        || scope_list.starts_with(' ')
        || scope_list.ends_with(' ')
        || scope_list.contains("  ")
    {
        return false;
    }
    scope_list.split(' ').all(is_valid_scope_token)
}

#[derive(Debug, Clone)]
struct ParsedCleanUrl {
    origin: String,
    path: String,
    canonical: String,
}

fn derive_well_known_path(resource_path: &str) -> String {
    if resource_path.is_empty() || resource_path == "/" {
        WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX.to_owned()
    } else {
        format!("{WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX}{resource_path}")
    }
}

fn parse_clean_http_url(
    raw: &str,
    tls_policy: OriginTlsPolicy,
    forbid_route_template_chars: bool,
) -> Result<ParsedCleanUrl, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("URL must be non-empty printable ASCII without whitespace or control chars");
    }
    if raw.contains(['"', '\\']) {
        return Err("URL must not contain quotes or backslashes");
    }

    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err("URL must include http:// or https:// scheme");
    };

    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err("URL scheme must be http or https");
    };

    if matches!(tls_policy, OriginTlsPolicy::RequireHttps) && !is_https {
        return Err("URL must use https:// under RequireHttps policy");
    }

    if rest.is_empty() {
        return Err("URL is missing host authority");
    }

    if rest.contains(['?', '#']) {
        return Err("URL must not contain query or fragment components");
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let auth = rest.get(..idx).ok_or("URL authority boundary invalid")?;
            let p = rest.get(idx..).ok_or("URL path boundary invalid")?;
            (auth, p)
        }
        None => (rest, ""),
    };

    if authority.contains('@') {
        return Err("URL must not contain userinfo");
    }

    let parsed_host = AllowedHost::parse(authority).map_err(|_| "URL authority is invalid")?;

    if !path.is_empty() {
        validate_url_path(path, forbid_route_template_chars)?;
    }

    let scheme_canonical = if is_https { "https" } else { "http" };
    let origin = format!("{scheme_canonical}://{parsed_host}");
    let normalized_path = if path == "/" { "" } else { path };
    let canonical = format!("{origin}{normalized_path}");

    Ok(ParsedCleanUrl {
        origin,
        path: normalized_path.to_owned(),
        canonical,
    })
}

fn validate_url_path(path: &str, forbid_route_template_chars: bool) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("URL path must start with '/'");
    }
    if path == "/" {
        return Ok(());
    }
    if path.contains("//") {
        return Err("URL path must not contain empty segments");
    }
    if forbid_route_template_chars && path.contains(['{', '}', '*']) {
        return Err("resource URL path must not contain route template characters");
    }

    let bytes = path.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err("URL path contains malformed percent-encoding");
            };
            if !b1.is_ascii_hexdigit() || !b2.is_ascii_hexdigit() {
                return Err("URL path contains malformed percent-encoding");
            }
            let hi = hex_nibble(b1);
            let lo = hex_nibble(b2);
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7f {
                return Err("URL path must not contain percent-encoded control characters");
            }
            i += 3;
            continue;
        }
        if !is_valid_url_path_byte(b) {
            return Err("URL path contains disallowed characters");
        }
        i += 1;
    }

    for segment in path.trim_start_matches('/').split('/') {
        if segment == "." || segment == ".." {
            return Err("URL path must not contain dot segments");
        }
    }

    Ok(())
}

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

const fn is_valid_url_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn is_valid_bearer_method(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 32
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 256
        && scope
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

fn is_header_safe_quoted_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

#[cfg(feature = "axum")]
fn metadata_bytes_response(bytes: Bytes) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Builds a `200 OK` `application/json` response with `Cache-Control: no-store` for `metadata`.
#[cfg(feature = "axum")]
#[must_use]
pub fn protected_resource_metadata_response(metadata: &ProtectedResourceMetadata) -> Response {
    match serde_json::to_vec(metadata) {
        Ok(bytes) => metadata_bytes_response(Bytes::from(bytes)),
        Err(_) => ApiError::new(ApplicationError::internal(
            "METADATA_SERIALIZATION_ERROR",
            "Failed to serialize metadata",
        ))
        .with_no_store()
        .into_response(),
    }
}

/// Constructs an Axum [`Router`] serving RFC 9728 `GET` (and `HEAD`) metadata at
/// [`ProtectedResourceMetadata::well_known_path`].
#[cfg(feature = "axum")]
pub fn protected_resource_metadata_router<S>(metadata: ProtectedResourceMetadata) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let path = metadata.well_known_path().to_owned();
    let pre_serialized = serde_json::to_vec(&metadata).ok().map(Bytes::from);
    Router::new().route(
        &path,
        get(move || {
            let body = pre_serialized.clone();
            async move {
                match body {
                    Some(bytes) => metadata_bytes_response(bytes),
                    None => ApiError::new(ApplicationError::internal(
                        "METADATA_SERIALIZATION_ERROR",
                        "Failed to serialize metadata",
                    ))
                    .with_no_store()
                    .into_response(),
                }
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9728_metadata_builder_derives_root_and_path_bearing_well_known_urls()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_meta = ProtectedResourceMetadata::builder("HTTPS://API.Example.COM")
            .with_authorization_server("https://auth.example.com")
            .with_scopes(["mcp:read", "mcp:write"])
            .with_resource_name("Example MCP")
            .with_resource_documentation("https://docs.example.com/mcp")
            .build()?;
        assert_eq!(root_meta.resource(), "https://api.example.com");
        assert_eq!(
            root_meta.authorization_servers(),
            &["https://auth.example.com"]
        );
        assert_eq!(root_meta.bearer_methods_supported(), &["header"]);
        assert_eq!(root_meta.scopes_supported(), &["mcp:read", "mcp:write"]);
        assert_eq!(root_meta.resource_name(), Some("Example MCP"));
        assert_eq!(
            root_meta.resource_documentation(),
            Some("https://docs.example.com/mcp")
        );
        assert_eq!(
            root_meta.well_known_path(),
            "/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            root_meta.resource_metadata_url(),
            "https://api.example.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            root_meta.www_authenticate_header()?,
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource""#
        );

        let path_meta = ProtectedResourceMetadata::builder("https://api.example.com:8443/v1/mcp")
            .with_authorization_server("https://auth.example.com/realms/main")
            .build()?;
        assert_eq!(path_meta.resource(), "https://api.example.com:8443/v1/mcp");
        assert_eq!(
            path_meta.well_known_path(),
            "/.well-known/oauth-protected-resource/v1/mcp"
        );
        assert_eq!(
            path_meta.resource_metadata_url(),
            "https://api.example.com:8443/.well-known/oauth-protected-resource/v1/mcp"
        );

        let roundtrip: ProtectedResourceMetadata =
            serde_json::from_str(&serde_json::to_string(&path_meta)?)?;
        assert_eq!(roundtrip, path_meta);
        assert!(
            serde_json::from_str::<ProtectedResourceMetadata>(
                r#"{"resource":"https://api.example.com/mcp\r\nX: 1","authorization_servers":["https://auth.example.com"]}"#
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rfc9728_metadata_and_www_authenticate_reject_unsafe_urls_and_headers()
    -> Result<(), HeaderSafetyError> {
        for bad_resource in [
            "http://api.example.com/mcp",
            "ftp://api.example.com/mcp",
            "https://user:pass@api.example.com/mcp",
            "https://api.example.com/mcp?a=1",
            "https://api.example.com/mcp#frag",
            "https://api.example.com/../secret",
            "https://api.example.com/a//b",
            "https://api.example.com/mcp%0d%0aInjected",
            "https://api.example.com/mcp/{id}",
            "https://api.example.com/mcp\"evil",
            "https://api.example.com/mcp\r\nX-Evil: 1",
        ] {
            assert!(
                ProtectedResourceMetadata::builder(bad_resource)
                    .with_authorization_server("https://auth.example.com")
                    .build()
                    .is_err(),
                "expected invalid resource URL `{bad_resource}`"
            );
        }

        assert!(matches!(
            ProtectedResourceMetadata::builder("https://api.example.com/mcp").build(),
            Err(MetadataValidationError::EmptyAuthorizationServers)
        ));

        assert_eq!(
            build_www_authenticate_bearer(
                "https://api.example.com/.well-known/oauth-protected-resource\"\r\nX-Bad: 1",
                None,
                None,
            ),
            Err(HeaderSafetyError::UnsafeMetadataUrl)
        );
        assert_eq!(
            build_www_authenticate_bearer(
                "https://api.example.com/.well-known/oauth-protected-resource",
                Some("invalid_token\r\nX-Bad: 1"),
                None,
            ),
            Err(HeaderSafetyError::UnsafeErrorCode)
        );
        assert_eq!(
            build_www_authenticate_bearer(
                "https://api.example.com/.well-known/oauth-protected-resource",
                Some("insufficient_scope"),
                Some("mcp:read\" evil"),
            ),
            Err(HeaderSafetyError::UnsafeScopeValue)
        );

        let full = build_www_authenticate_bearer(
            "https://api.example.com/.well-known/oauth-protected-resource/mcp",
            Some("insufficient_scope"),
            Some("mcp:read mcp:tools"),
        )?;
        assert_eq!(
            full,
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="mcp:read mcp:tools""#
        );
        Ok(())
    }
}
