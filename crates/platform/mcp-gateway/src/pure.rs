//! Pure, zero-I/O decision core for Streamable HTTP MCP security boundaries and RFC 9728
//! OAuth Protected Resource Metadata construction.
//!
//! Contains no `tokio`, `axum`, `tower`, `rmcp`, network, filesystem, or wall-clock references
//! (`SK-AR-02`).

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;
use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use svrkit_http::origin::{
    OriginCheckError, OriginTlsPolicy, OriginValidationError, WebOrigin, evaluate_origin_allowlist,
    parse_allowed_origins,
};
use thiserror::Error;

/// Default maximum request body size enforced by the MCP Streamable HTTP gateway (`64 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// RFC 9728 well-known path prefix for OAuth Protected Resource Metadata.
pub const WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX: &str =
    "/.well-known/oauth-protected-resource";

/// Default OAuth bearer token transport method advertised in RFC 9728 metadata.
pub const DEFAULT_BEARER_METHOD: &str = "header";

/// Default static machine-readable code used for redacted internal, `ServiceNotReady`, and
/// `DataIntegrityError` payloads when structured `data` output is opted into via [`McpErrorPolicy`].
pub const DEFAULT_INTERNAL_ERROR_CODE: &str = "INTERNAL_ERROR";

/// Default static public title used for redacted internal, `ServiceNotReady`, and
/// `DataIntegrityError` payloads when structured `data` output is opted into via [`McpErrorPolicy`].
pub const DEFAULT_INTERNAL_ERROR_TITLE: &str = "Internal Server Error";

/// Pure-data specification customizing RFC 9457 `401` Cookie rejection fields in [`McpErrorPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieRejectionSpec {
    pub code: Cow<'static, str>,
    pub title: Cow<'static, str>,
    pub problem_type: Option<Cow<'static, str>>,
}

/// Pure-data specification for rendering `403` Origin rejections as a JSON-RPC 2.0 error envelope
/// in [`McpErrorPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginRejectionJsonRpcSpec {
    pub code: Cow<'static, str>,
    pub title: Cow<'static, str>,
}

/// Small, pure-data opt-in policy customizing JSON-RPC error mapping and gateway rejection shapes.
///
/// [`McpErrorPolicy::default`] preserves standard `rmcp` JSON-RPC error codes (`-32603`/`-32602`/
/// `-32601`/`-32600`/`-32002`), fail-closed `data: None` on redacted internal, `ServiceNotReady`,
/// and `DataIntegrityError` errors, and standard RFC 9457 gateway rejections (`COOKIE_NOT_ALLOWED` /
/// `ORIGIN_NOT_ALLOWED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpErrorPolicy {
    auth_error_code: Option<i32>,
    other_error_code: Option<i32>,
    public_message: Option<Cow<'static, str>>,
    include_title_in_data: bool,
    internal_error_code: Cow<'static, str>,
    internal_error_title: Cow<'static, str>,
    cookie_rejection: Option<CookieRejectionSpec>,
    origin_rejection_jsonrpc: Option<OriginRejectionJsonRpcSpec>,
}

impl Default for McpErrorPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl McpErrorPolicy {
    /// Creates a policy with standard `rmcp` and RFC 9457 defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            auth_error_code: None,
            other_error_code: None,
            public_message: None,
            include_title_in_data: false,
            internal_error_code: Cow::Borrowed(DEFAULT_INTERNAL_ERROR_CODE),
            internal_error_title: Cow::Borrowed(DEFAULT_INTERNAL_ERROR_TITLE),
            cookie_rejection: None,
            origin_rejection_jsonrpc: None,
        }
    }

    /// Sets a custom JSON-RPC `i32` error code for `Unauthenticated` and `Forbidden` errors.
    #[must_use]
    pub const fn with_auth_error_code(mut self, code: i32) -> Self {
        self.auth_error_code = Some(code);
        self
    }

    /// Sets a custom JSON-RPC `i32` error code for non-auth public errors and redacted internal,
    /// `ServiceNotReady`, and `DataIntegrityError` errors.
    #[must_use]
    pub const fn with_other_error_code(mut self, code: i32) -> Self {
        self.other_error_code = Some(code);
        self
    }

    /// Convenience builder setting both `auth_error_code` (`Unauthenticated`/`Forbidden`) and
    /// `other_error_code`.
    #[must_use]
    pub const fn with_error_codes(mut self, auth_code: i32, other_code: i32) -> Self {
        self.auth_error_code = Some(auth_code);
        self.other_error_code = Some(other_code);
        self
    }

    /// Sets a uniform static public JSON-RPC `message` applied to mapped errors (ignoring blank
    /// strings so messages are never empty).
    #[must_use]
    pub fn with_public_message(mut self, message: impl Into<Cow<'static, str>>) -> Self {
        let msg = message.into();
        if !msg.trim().is_empty() {
            self.public_message = Some(msg);
        }
        self
    }

    /// Enables including `"title"` in `ErrorData.data` for public errors and emitting only safe
    /// static `{ "code", "title" }` in `ErrorData.data` for redacted internal, `ServiceNotReady`,
    /// and `DataIntegrityError` errors (instead of `data: None`).
    #[must_use]
    pub const fn with_title_in_data(mut self, include: bool) -> Self {
        self.include_title_in_data = include;
        self
    }

    /// Configures the static public `code` and `title` emitted in `ErrorData.data` for redacted
    /// internal, `ServiceNotReady`, and `DataIntegrityError` errors when
    /// [`Self::with_title_in_data`] is enabled.
    ///
    /// Blank values fall back to [`DEFAULT_INTERNAL_ERROR_CODE`] /
    /// [`DEFAULT_INTERNAL_ERROR_TITLE`]. Never exposes internal diagnostics or source chains.
    #[must_use]
    pub fn with_internal_error_data(
        mut self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        let code = code.into();
        if !code.trim().is_empty() {
            self.internal_error_code = code;
        }
        let title = title.into();
        if !title.trim().is_empty() {
            self.internal_error_title = title;
        }
        self
    }

    /// Opts into custom RFC 9457 Problem Details fields on `401` Cookie rejections while keeping
    /// `401 Unauthorized`, `Cache-Control: no-store`, and `WWW-Authenticate` mandatory.
    #[must_use]
    pub fn with_cookie_rejection(
        mut self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
        problem_type: Option<impl Into<Cow<'static, str>>>,
    ) -> Self {
        let problem_type = problem_type
            .map(Into::into)
            .filter(|pt| !pt.trim().is_empty());
        self.cookie_rejection = Some(CookieRejectionSpec {
            code: code.into(),
            title: title.into(),
            problem_type,
        });
        self
    }

    /// Opts into rendering `403` Origin rejections as a JSON-RPC 2.0 error envelope with
    /// `error.data.code` / `error.data.title` mapped through this policy, preserving `403` and
    /// `Cache-Control: no-store`.
    #[must_use]
    pub fn with_origin_rejection_jsonrpc(
        mut self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        self.origin_rejection_jsonrpc = Some(OriginRejectionJsonRpcSpec {
            code: code.into(),
            title: title.into(),
        });
        self
    }

    #[must_use]
    pub const fn auth_error_code(&self) -> Option<i32> {
        self.auth_error_code
    }

    #[must_use]
    pub const fn other_error_code(&self) -> Option<i32> {
        self.other_error_code
    }

    #[must_use]
    pub fn public_message(&self) -> Option<&str> {
        self.public_message.as_deref()
    }

    #[must_use]
    pub const fn includes_title_in_data(&self) -> bool {
        self.include_title_in_data
    }

    #[must_use]
    pub fn internal_error_code(&self) -> &str {
        &self.internal_error_code
    }

    #[must_use]
    pub fn internal_error_title(&self) -> &str {
        &self.internal_error_title
    }

    #[must_use]
    pub fn cookie_rejection(&self) -> Option<&CookieRejectionSpec> {
        self.cookie_rejection.as_ref()
    }

    #[must_use]
    pub fn origin_rejection_jsonrpc(&self) -> Option<&OriginRejectionJsonRpcSpec> {
        self.origin_rejection_jsonrpc.as_ref()
    }
}

/// Error returned when parsing an [`AllowedHost`] entry or allowlist fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostValidationError {
    #[error("allowed host list cannot be empty")]
    Empty,
    #[error("invalid host or authority `{host}`")]
    InvalidHost { host: String },
}

/// Validated canonical HTTP `Host` / HTTP/2 `:authority` value (`host[:port]`).
///
/// Rejects schemes, userinfo (`user@`), paths, queries, fragments, port `0`, trailing dots,
/// unbracketed IPv6 literals, whitespace, and control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowedHost {
    raw: String,
    host_end: usize,
    port: Option<u16>,
}

impl AllowedHost {
    /// Parses a single `host[:port]` authority string into canonical lowercase form.
    pub fn parse(raw: &str) -> Result<Self, HostValidationError> {
        if raw.is_empty()
            || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || raw.contains(['/', '\\', '?', '#', '@'])
        {
            return Err(HostValidationError::InvalidHost {
                host: raw.to_owned(),
            });
        }

        let Some((host, port)) = parse_host_port(raw) else {
            return Err(HostValidationError::InvalidHost {
                host: raw.to_owned(),
            });
        };

        let host_canonical = host.to_ascii_lowercase();
        let host_end = host_canonical.len();
        let mut canonical = String::with_capacity(raw.len());
        canonical.push_str(&host_canonical);
        if let Some(p) = port {
            canonical.push(':');
            canonical.push_str(&p.to_string());
        }

        Ok(Self {
            raw: canonical,
            host_end,
            port,
        })
    }

    /// Returns the canonical lowercase `host[:port]` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the canonical lowercase host portion (bracketed for IPv6, e.g. `"[::1]"`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.raw[..self.host_end]
    }

    /// Returns the explicit port if present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

impl fmt::Display for AllowedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for AllowedHost {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for AllowedHost {
    type Err = HostValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AllowedHost {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for AllowedHost {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strictly parses a non-empty allowlist of [`AllowedHost`] entries.
pub fn parse_allowed_hosts<S: AsRef<str>>(
    hosts: &[S],
) -> Result<Vec<AllowedHost>, HostValidationError> {
    if hosts.is_empty() {
        return Err(HostValidationError::Empty);
    }
    let mut parsed = Vec::with_capacity(hosts.len());
    for host in hosts {
        parsed.push(AllowedHost::parse(host.as_ref())?);
    }
    Ok(parsed)
}

/// Pure error returned by [`evaluate_host_and_authority`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HostCheckError {
    #[error("request is missing both Host header and HTTP/2 :authority")]
    MissingHost,
    #[error("Host header or HTTP/2 :authority is malformed")]
    MalformedHost,
    #[error("Host header does not match HTTP/2 :authority")]
    HostAuthorityMismatch,
    #[error("Host or HTTP/2 :authority is not in the configured allowlist")]
    HostNotAllowed,
}

/// Strictly validates incoming HTTP/1.1 `Host` header and/or HTTP/2 `:authority` against
/// `allowed`.
///
/// - Missing both `host_header` and `uri_authority` -> [`HostCheckError::MissingHost`].
/// - Malformed syntax (userinfo, path, invalid host/port) -> [`HostCheckError::MalformedHost`].
/// - Both present and canonically unequal -> [`HostCheckError::HostAuthorityMismatch`].
/// - Not present in `allowed` -> [`HostCheckError::HostNotAllowed`].
pub fn evaluate_host_and_authority(
    host_header: Option<&str>,
    uri_authority: Option<&str>,
    allowed: &[AllowedHost],
) -> Result<AllowedHost, HostCheckError> {
    let resolved = match (host_header, uri_authority) {
        (None, None) => return Err(HostCheckError::MissingHost),
        (Some(host), None) => {
            AllowedHost::parse(host).map_err(|_| HostCheckError::MalformedHost)?
        }
        (None, Some(authority)) => {
            AllowedHost::parse(authority).map_err(|_| HostCheckError::MalformedHost)?
        }
        (Some(host), Some(authority)) => {
            let parsed_host =
                AllowedHost::parse(host).map_err(|_| HostCheckError::MalformedHost)?;
            let parsed_authority =
                AllowedHost::parse(authority).map_err(|_| HostCheckError::MalformedHost)?;
            if parsed_host != parsed_authority {
                return Err(HostCheckError::HostAuthorityMismatch);
            }
            parsed_host
        }
    };

    if allowed.iter().any(|entry| entry == &resolved) {
        Ok(resolved)
    } else {
        Err(HostCheckError::HostNotAllowed)
    }
}

/// Explicit policy controlling `Origin` header validation and missing-`Origin` behavior on MCP
/// requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Fail-closed default: every request MUST include a single valid `Origin` header matching
    /// one of the configured [`WebOrigin`] entries. Missing, duplicate, malformed, or unlisted
    /// origins are rejected with `403 Forbidden`.
    RequireAllowed(Vec<WebOrigin>),
    /// Permits non-browser MCP clients that omit the `Origin` header, while still strictly
    /// validating any present `Origin` header against the allowlist (rejecting duplicates,
    /// `"null"`, malformed, or unlisted origins with `403 Forbidden`). An empty allowlist rejects
    /// all requests carrying an `Origin` header.
    AllowMissingValidatePresent(Vec<WebOrigin>),
}

impl OriginPolicy {
    /// Builds an [`OriginPolicy::RequireAllowed`] from a non-empty list of origins validated under
    /// `tls_policy`.
    pub fn require_allowed<S: AsRef<str>>(
        origins: &[S],
        tls_policy: OriginTlsPolicy,
    ) -> Result<Self, OriginValidationError> {
        Ok(Self::RequireAllowed(parse_allowed_origins(
            origins, tls_policy,
        )?))
    }

    /// Builds an [`OriginPolicy::AllowMissingValidatePresent`] validating every provided origin
    /// under `tls_policy`. An empty slice permits only requests without an `Origin` header.
    pub fn allow_missing_validate_present<S: AsRef<str>>(
        origins: &[S],
        tls_policy: OriginTlsPolicy,
    ) -> Result<Self, OriginValidationError> {
        let mut parsed = Vec::with_capacity(origins.len());
        for origin in origins {
            parsed.push(WebOrigin::parse(origin.as_ref(), tls_policy)?);
        }
        Ok(Self::AllowMissingValidatePresent(parsed))
    }

    /// Returns the configured allowed origins slice.
    #[must_use]
    pub fn allowed_origins(&self) -> &[WebOrigin] {
        match self {
            Self::RequireAllowed(origins) | Self::AllowMissingValidatePresent(origins) => origins,
        }
    }

    /// Returns `true` when requests without an `Origin` header are rejected.
    #[must_use]
    pub const fn requires_origin(&self) -> bool {
        matches!(self, Self::RequireAllowed(_))
    }
}

/// Evaluates an incoming `Origin` header value against [`OriginPolicy`].
pub fn evaluate_mcp_origin(
    origin_header: Option<&str>,
    policy: &OriginPolicy,
) -> Result<(), OriginCheckError> {
    match policy {
        OriginPolicy::RequireAllowed(allowed) => {
            evaluate_origin_allowlist(origin_header, allowed, true)
        }
        OriginPolicy::AllowMissingValidatePresent(allowed) => {
            evaluate_origin_allowlist(origin_header, allowed, false)
        }
    }
}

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
    ///
    /// - `https://api.example.com` -> `"/.well-known/oauth-protected-resource"`
    /// - `https://api.example.com/mcp` -> `"/.well-known/oauth-protected-resource/mcp"`
    /// - `https://api.example.com/v1/mcp` -> `"/.well-known/oauth-protected-resource/v1/mcp"`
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

        // Verify the derived URL is strictly safe for `WWW-Authenticate` header emission.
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
        Some(idx) => (&rest[..idx], &rest[idx..]),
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
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err("URL path contains malformed percent-encoding");
            }
            let hi = hex_nibble(bytes[i + 1]);
            let lo = hex_nibble(bytes[i + 2]);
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

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn is_valid_url_path_byte(b: u8) -> bool {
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

fn parse_host_port(host_port: &str) -> Option<(&str, Option<u16>)> {
    if host_port.is_empty() {
        return None;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']')?;
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let bracketed_host = &host_port[..ipv6_str.len() + 2];
        let port = match remainder {
            "" => None,
            _ => Some(parse_port(remainder.strip_prefix(':')?)?),
        };
        return Some((bracketed_host, port));
    }

    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (host_port, None),
    };

    if !is_valid_host(host) {
        return None;
    }

    Some((host, port_opt))
}

fn parse_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_parses_valid_hosts_and_rejects_malformed() {
        let h1 = AllowedHost::parse("API.Example.COM:8443").unwrap();
        assert_eq!(h1.as_str(), "api.example.com:8443");
        assert_eq!(h1.host(), "api.example.com");
        assert_eq!(h1.port(), Some(8443));

        let h2 = AllowedHost::parse("[2001:DB8::1]:443").unwrap();
        assert_eq!(h2.as_str(), "[2001:db8::1]:443");
        assert_eq!(h2.host(), "[2001:db8::1]");
        assert_eq!(h2.port(), Some(443));

        let h3 = AllowedHost::parse("127.0.0.1").unwrap();
        assert_eq!(h3.as_str(), "127.0.0.1");
        assert_eq!(h3.port(), None);

        assert_eq!(
            parse_allowed_hosts::<&str>(&[]),
            Err(HostValidationError::Empty)
        );

        for bad in [
            "",
            " api.example.com",
            "api.example.com ",
            "https://api.example.com",
            "user@api.example.com",
            "api.example.com/mcp",
            "api.example.com?x=1",
            "api.example.com#frag",
            "api.example.com:",
            "api.example.com:0",
            "api.example.com:99999",
            "api.example.com:80:80",
            "::1",
            "[bad-ip]",
            "bad..example.com",
            "-lead.example.com",
            "trail-.example.com",
            "api.example.com.",
            "api.example.com\r\n",
        ] {
            assert!(
                AllowedHost::parse(bad).is_err(),
                "expected InvalidHost for `{bad}`"
            );
        }
    }

    #[test]
    fn evaluate_host_and_authority_handles_http1_http2_missing_mismatch_and_allowlist() {
        let allowed = parse_allowed_hosts(&["api.example.com", "[::1]:8443"]).unwrap();

        // HTTP/1.1 Host only
        assert_eq!(
            evaluate_host_and_authority(Some("API.Example.COM"), None, &allowed)
                .unwrap()
                .as_str(),
            "api.example.com"
        );
        // HTTP/2 :authority only
        assert_eq!(
            evaluate_host_and_authority(None, Some("[::1]:8443"), &allowed)
                .unwrap()
                .as_str(),
            "[::1]:8443"
        );
        // Both present and canonically equal
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), Some("API.EXAMPLE.COM"), &allowed)
                .unwrap()
                .as_str(),
            "api.example.com"
        );

        // Missing both -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(None, None, &allowed),
            Err(HostCheckError::MissingHost)
        );
        // Host and :authority mismatch -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), Some("[::1]:8443"), &allowed),
            Err(HostCheckError::HostAuthorityMismatch)
        );
        // Malformed host or userinfo in :authority -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(None, Some("user@api.example.com"), &allowed),
            Err(HostCheckError::MalformedHost)
        );
        // Valid syntax but not in allowlist
        assert_eq!(
            evaluate_host_and_authority(Some("evil.example.com"), None, &allowed),
            Err(HostCheckError::HostNotAllowed)
        );
        // Port mismatch is not silently ignored
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com:443"), None, &allowed),
            Err(HostCheckError::HostNotAllowed)
        );
    }

    #[test]
    fn origin_policy_makes_missing_origin_behavior_explicit() {
        let strict = OriginPolicy::require_allowed(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &strict),
            Ok(())
        );
        assert_eq!(
            evaluate_mcp_origin(None, &strict),
            Err(OriginCheckError::MissingOrigin)
        );
        assert_eq!(
            evaluate_mcp_origin(Some("null"), &strict),
            Err(OriginCheckError::MalformedOrigin)
        );
        assert_eq!(
            evaluate_mcp_origin(Some("https://evil.example.com"), &strict),
            Err(OriginCheckError::OriginNotAllowed)
        );

        let non_browser = OriginPolicy::allow_missing_validate_present(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(evaluate_mcp_origin(None, &non_browser), Ok(()));
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &non_browser),
            Ok(())
        );
        assert_eq!(
            evaluate_mcp_origin(Some("https://evil.example.com"), &non_browser),
            Err(OriginCheckError::OriginNotAllowed)
        );

        // Empty allowlist with AllowMissingValidatePresent rejects all browser origins.
        let non_browser_only = OriginPolicy::allow_missing_validate_present::<&str>(
            &[],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(evaluate_mcp_origin(None, &non_browser_only), Ok(()));
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &non_browser_only),
            Err(OriginCheckError::OriginNotAllowed)
        );
    }

    #[test]
    fn rfc9728_metadata_builder_derives_root_and_path_bearing_well_known_urls() {
        let root_meta = ProtectedResourceMetadata::builder("HTTPS://API.Example.COM")
            .with_authorization_server("https://auth.example.com")
            .with_scopes(["mcp:read", "mcp:write"])
            .with_resource_name("Example MCP")
            .with_resource_documentation("https://docs.example.com/mcp")
            .build()
            .unwrap();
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
            root_meta.www_authenticate_header().unwrap(),
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource""#
        );

        // Path-bearing resource per RFC 9728 §3.1
        let path_meta = ProtectedResourceMetadata::builder("https://api.example.com:8443/v1/mcp")
            .with_authorization_server("https://auth.example.com/realms/main")
            .build()
            .unwrap();
        assert_eq!(path_meta.resource(), "https://api.example.com:8443/v1/mcp");
        assert_eq!(
            path_meta.well_known_path(),
            "/.well-known/oauth-protected-resource/v1/mcp"
        );
        assert_eq!(
            path_meta.resource_metadata_url(),
            "https://api.example.com:8443/.well-known/oauth-protected-resource/v1/mcp"
        );

        // Validated serde round-trip recomputes well_known_path & resource_metadata_url and rejects invalid payloads
        let roundtrip: ProtectedResourceMetadata =
            serde_json::from_str(&serde_json::to_string(&path_meta).unwrap()).unwrap();
        assert_eq!(roundtrip, path_meta);
        assert!(
            serde_json::from_str::<ProtectedResourceMetadata>(
                r#"{"resource":"https://api.example.com/mcp\r\nX: 1","authorization_servers":["https://auth.example.com"]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn rfc9728_metadata_and_www_authenticate_reject_unsafe_urls_and_headers() {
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

        // Missing authorization_servers rejected
        assert!(matches!(
            ProtectedResourceMetadata::builder("https://api.example.com/mcp").build(),
            Err(MetadataValidationError::EmptyAuthorizationServers)
        ));

        // Header injection attempts rejected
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
        )
        .unwrap();
        assert_eq!(
            full,
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="mcp:read mcp:tools""#
        );
    }
}
