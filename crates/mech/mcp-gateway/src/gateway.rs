//! Composable, stateless Streamable HTTP MCP Axum/Tower security gateway middleware.
//!
//! Enforces transport security boundaries and tool-risk policy gates:
//! - Strict `Host` / HTTP/2 `:authority` allowlisting (`403 Forbidden`, RFC 9457).
//! - Strict `Origin` allowlisting with explicit missing-`Origin` policy (`403 Forbidden`, RFC 9457).
//! - Ambient `Cookie` rejection (`401 Unauthorized` + `WWW-Authenticate: Bearer resource_metadata="..."`).
//! - Explicit Bearer authentication boundary via injected [`BearerVerifier`] or
//!   [`BearerAuthPolicy::DelegatedToUpstream`].
//! - Upfront `Content-Length` pre-check and configurable streaming request body limit (default
//!   `256 KiB`), rejecting oversized payloads with `413 Payload Too Large` and duplicate/invalid
//!   `Content-Length` with `400 Bad Request`.
//! - Optional [`ToolRiskRegistry`] enforcement blocking autonomous MCP `tools/call` invocations
//!   targeting [`crate::risk::AiRiskTier::HumanOnlyCommit`] with a JSON-RPC 2.0 §5 compliant
//!   error envelope (`"id"` preserved or `null`, `"code": "HUMAN_CONFIRMATION_REQUIRED"`) and
//!   [`SecurityAuditSink`] emission.
//! - Unconditional `Cache-Control: no-store` on all responses.

use std::any::Any;
use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::Response;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use svrkit_axum::headers::{SingleHeaderError, extract_optional_bearer_str, single_header};
use svrkit_axum::middleware::{ResponseFuture, apply_body_limit_layer};
use svrkit_axum::observation::RequestContext;
use svrkit_axum::response::ApiError;
use svrkit_axum::security::{SecurityAuditEvent, SecurityAuditKind, SecurityAuditSink};
use svrkit_core::ApplicationError;
use svrkit_http::ProblemPolicy;
use svrkit_http::origin::OriginCheckError;
use tower::{Layer, Service};

use crate::jsonrpc::JsonRpcErrorEnvelope;
use crate::metadata::{
    HeaderSafetyError, ProtectedResourceMetadata, build_www_authenticate_bearer,
};
use crate::policy::{
    AllowedHost, DEFAULT_MAX_BODY_BYTES, HostCheckError, HostValidationError, McpErrorPolicy,
    OriginPolicy, evaluate_host_and_authority, evaluate_mcp_origin, parse_allowed_hosts,
};
use crate::risk::{ToolRiskRegistry, evaluate_jsonrpc_tool_risk};

/// Authenticated principal returned by an injected [`BearerVerifier`] and inserted into request
/// extensions for downstream application authorization checks.
#[derive(Clone)]
pub struct VerifiedBearerPrincipal {
    subject: String,
    scopes: Vec<String>,
    extra: Option<Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for VerifiedBearerPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedBearerPrincipal")
            .field("subject", &self.subject)
            .field("scopes", &self.scopes)
            .field("has_extra", &self.extra.is_some())
            .finish()
    }
}

impl VerifiedBearerPrincipal {
    /// Creates a [`VerifiedBearerPrincipal`] for `subject`.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            scopes: Vec::new(),
            extra: None,
        }
    }

    /// Attaches granted OAuth scopes to this principal.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Attaches application-defined typed claims/tenant metadata to this principal.
    #[must_use]
    pub fn with_extra<T: Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extra = Some(Arc::new(value));
        self
    }

    /// Returns the verified principal subject identifier.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns granted OAuth scopes.
    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Retrieves typed metadata attached via [`Self::with_extra`], if present and matching `T`.
    #[must_use]
    pub fn extra<T: 'static>(&self) -> Option<&T> {
        self.extra.as_deref().and_then(|v| v.downcast_ref::<T>())
    }

    /// Returns `true` if `scope` is in [`Self::scopes`].
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Request context supplied to [`BearerVerifier::verify`].
#[derive(Debug, Clone, Copy)]
pub struct BearerVerificationRequest<'a> {
    token: &'a str,
    method: &'a Method,
    path: &'a str,
    host: &'a AllowedHost,
    resource: &'a str,
}

impl<'a> BearerVerificationRequest<'a> {
    /// Constructs a [`BearerVerificationRequest`].
    #[must_use]
    pub const fn new(
        token: &'a str,
        method: &'a Method,
        path: &'a str,
        host: &'a AllowedHost,
        resource: &'a str,
    ) -> Self {
        Self {
            token,
            method,
            path,
            host,
            resource,
        }
    }

    /// Returns the extracted Bearer token string.
    #[must_use]
    pub const fn token(&self) -> &'a str {
        self.token
    }

    /// Returns the HTTP request method.
    #[must_use]
    pub const fn method(&self) -> &'a Method {
        self.method
    }

    /// Returns the request URI path.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Returns the canonical validated `Host` / HTTP/2 `:authority`.
    #[must_use]
    pub const fn host(&self) -> &'a AllowedHost {
        self.host
    }

    /// Returns the configured RFC 9728 `resource` URI for RFC 8707 audience binding checks.
    #[must_use]
    pub const fn resource(&self) -> &'a str {
        self.resource
    }
}

/// Typed rejection returned by [`BearerVerifier::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BearerAuthError {
    /// Token is invalid, expired, revoked, or bound to a different `resource`/`aud`.
    InvalidToken { detail: Option<String> },
    /// Token authenticated the caller, but lacks required OAuth scopes.
    InsufficientScope { required_scope: Option<String> },
    /// Caller is authenticated but not authorized for this resource/action (`403 Forbidden`).
    Forbidden { detail: Option<String> },
    /// Auth backend or required persistent-audit store is unavailable (`503 Service Unavailable`).
    ServiceUnavailable,
    /// Unexpected internal verifier fault (`500 Internal Server Error`).
    Internal,
}

impl BearerAuthError {
    #[must_use]
    pub fn invalid_token(detail: impl Into<String>) -> Self {
        Self::InvalidToken {
            detail: Some(detail.into()),
        }
    }

    #[must_use]
    pub fn insufficient_scope(required_scope: impl Into<String>) -> Self {
        Self::InsufficientScope {
            required_scope: Some(required_scope.into()),
        }
    }

    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::Forbidden {
            detail: Some(detail.into()),
        }
    }
}

/// Primary zero-allocation RPITIT Bearer verifier contract.
pub trait BearerVerifier: Send + Sync + 'static {
    fn verify<'a>(
        &'a self,
        request: BearerVerificationRequest<'a>,
    ) -> impl Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a;
}

impl<T: BearerVerifier> BearerVerifier for Arc<T> {
    fn verify<'a>(
        &'a self,
        request: BearerVerificationRequest<'a>,
    ) -> impl Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a {
        BearerVerifier::verify(self.as_ref(), request)
    }
}

/// Object-safe dynamic-dispatch wrapper for [`BearerVerifier`] (`Arc<dyn DynBearerVerifier>`).
pub trait DynBearerVerifier: Send + Sync + 'static {
    fn verify<'a>(
        &'a self,
        request: BearerVerificationRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a>>;
}

impl<T: BearerVerifier> DynBearerVerifier for T {
    fn verify<'a>(
        &'a self,
        request: BearerVerificationRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a>>
    {
        Box::pin(BearerVerifier::verify(self, request))
    }
}

/// Explicit Bearer authentication responsibility boundary for [`McpGatewayConfig`].
#[derive(Clone)]
pub enum BearerAuthPolicy {
    /// Gateway authenticates every request through the injected [`DynBearerVerifier`] and inserts
    /// [`VerifiedBearerPrincipal`] into request extensions.
    Verified(Arc<dyn DynBearerVerifier>),
    /// Transport-only gateway mode: does not auto-authenticate `Authorization` headers or
    /// fabricate [`VerifiedBearerPrincipal`]; callers MUST enforce auth in the inner service.
    DelegatedToUpstream,
}

impl BearerAuthPolicy {
    /// Wraps any [`BearerVerifier`] (or [`DynBearerVerifier`]) in [`Self::Verified`].
    #[must_use]
    pub fn verified(verifier: impl DynBearerVerifier) -> Self {
        Self::Verified(Arc::new(verifier))
    }
}

impl fmt::Debug for BearerAuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified(_) => f.write_str("BearerAuthPolicy::Verified(<verifier>)"),
            Self::DelegatedToUpstream => f.write_str("BearerAuthPolicy::DelegatedToUpstream"),
        }
    }
}

/// Errors returned when constructing [`McpGatewayConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpConfigError {
    #[error(transparent)]
    Host(#[from] HostValidationError),
    #[error(transparent)]
    HeaderSafety(#[from] HeaderSafetyError),
    #[error("maximum request body bytes must be greater than zero")]
    InvalidBodyLimit,
    #[error("WWW-Authenticate header could not be encoded as a valid HTTP HeaderValue")]
    InvalidHeaderValue,
}

/// Immutable configuration for [`McpGatewayLayer`] and [`with_mcp_gateway`].
#[derive(Clone)]
pub struct McpGatewayConfig {
    allowed_hosts: Vec<AllowedHost>,
    origin_policy: OriginPolicy,
    metadata: ProtectedResourceMetadata,
    base_www_authenticate: HeaderValue,
    invalid_token_www_authenticate: HeaderValue,
    auth_policy: BearerAuthPolicy,
    error_policy: McpErrorPolicy,
    max_body_bytes: usize,
    tool_risk_registry: Option<ToolRiskRegistry>,
    audit_sink: Option<Arc<dyn SecurityAuditSink>>,
}

impl fmt::Debug for McpGatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpGatewayConfig")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("origin_policy", &self.origin_policy)
            .field("resource", &self.metadata.resource())
            .field(
                "resource_metadata_url",
                &self.metadata.resource_metadata_url(),
            )
            .field("auth_policy", &self.auth_policy)
            .field("error_policy", &self.error_policy)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("has_tool_risk_registry", &self.tool_risk_registry.is_some())
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl McpGatewayConfig {
    /// Constructs a validated [`McpGatewayConfig`] defaulting to `256 KiB` max body size.
    pub fn new<S: AsRef<str>>(
        allowed_hosts: &[S],
        origin_policy: OriginPolicy,
        metadata: ProtectedResourceMetadata,
        auth_policy: BearerAuthPolicy,
    ) -> Result<Self, McpConfigError> {
        let parsed_hosts = parse_allowed_hosts(allowed_hosts)?;
        let base_raw = build_www_authenticate_bearer(metadata.resource_metadata_url(), None, None)?;
        let invalid_raw = build_www_authenticate_bearer(
            metadata.resource_metadata_url(),
            Some("invalid_token"),
            None,
        )?;
        let base_www_authenticate =
            HeaderValue::from_str(&base_raw).map_err(|_| McpConfigError::InvalidHeaderValue)?;
        let invalid_token_www_authenticate =
            HeaderValue::from_str(&invalid_raw).map_err(|_| McpConfigError::InvalidHeaderValue)?;

        Ok(Self {
            allowed_hosts: parsed_hosts,
            origin_policy,
            metadata,
            base_www_authenticate,
            invalid_token_www_authenticate,
            auth_policy,
            error_policy: McpErrorPolicy::default(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            tool_risk_registry: None,
            audit_sink: None,
        })
    }

    /// Configures an opt-in [`McpErrorPolicy`].
    #[must_use]
    pub fn with_error_policy(mut self, policy: McpErrorPolicy) -> Self {
        self.error_policy = policy;
        self
    }

    /// Overrides the maximum request body size in bytes (default: [`DEFAULT_MAX_BODY_BYTES`] = `256 KiB`).
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Result<Self, McpConfigError> {
        if max_bytes == 0 {
            return Err(McpConfigError::InvalidBodyLimit);
        }
        self.max_body_bytes = max_bytes;
        Ok(self)
    }

    /// Attaches a [`ToolRiskRegistry`] enforced on incoming MCP `POST` JSON-RPC `tools/call`
    /// payloads, deterministically blocking [`crate::risk::AiRiskTier::HumanOnlyCommit`] calls
    /// with a structured `HUMAN_CONFIRMATION_REQUIRED` JSON-RPC 2.0 error envelope and audit event.
    #[must_use]
    pub fn with_tool_risk_registry(mut self, registry: ToolRiskRegistry) -> Self {
        self.tool_risk_registry = Some(registry);
        self
    }

    /// Attaches an observation-only [`SecurityAuditSink`] notified on every gateway rejection.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn SecurityAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    #[must_use]
    pub fn allowed_hosts(&self) -> &[AllowedHost] {
        &self.allowed_hosts
    }

    #[must_use]
    pub const fn origin_policy(&self) -> &OriginPolicy {
        &self.origin_policy
    }

    #[must_use]
    pub const fn metadata(&self) -> &ProtectedResourceMetadata {
        &self.metadata
    }

    #[must_use]
    pub fn resource_metadata_url(&self) -> &str {
        self.metadata.resource_metadata_url()
    }

    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    #[must_use]
    pub const fn auth_policy(&self) -> &BearerAuthPolicy {
        &self.auth_policy
    }

    #[must_use]
    pub const fn error_policy(&self) -> &McpErrorPolicy {
        &self.error_policy
    }

    #[must_use]
    pub const fn tool_risk_registry(&self) -> Option<&ToolRiskRegistry> {
        self.tool_risk_registry.as_ref()
    }

    fn insufficient_scope_www_authenticate(&self, required_scope: Option<&str>) -> HeaderValue {
        let formatted = build_www_authenticate_bearer(
            self.metadata.resource_metadata_url(),
            Some("insufficient_scope"),
            required_scope,
        )
        .or_else(|_| {
            build_www_authenticate_bearer(
                self.metadata.resource_metadata_url(),
                Some("insufficient_scope"),
                None,
            )
        });
        formatted
            .ok()
            .and_then(|s| HeaderValue::from_str(&s).ok())
            .unwrap_or_else(|| self.base_www_authenticate.clone())
    }
}

/// Default zero-sized verifier marker for [`McpGatewayLayer`] delegating Bearer verification
/// dynamically to [`McpGatewayConfig::auth_policy`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ErasedBearerVerifier;

mod sealed {
    use super::*;

    pub trait BearerDispatch: Clone + Send + Sync + 'static {
        fn requires_bearer(&self, config: &McpGatewayConfig) -> bool;

        fn verify<'a>(
            &'a self,
            config: &'a McpGatewayConfig,
            request: BearerVerificationRequest<'a>,
        ) -> impl Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a;
    }

    impl BearerDispatch for ErasedBearerVerifier {
        fn requires_bearer(&self, config: &McpGatewayConfig) -> bool {
            matches!(config.auth_policy, BearerAuthPolicy::Verified(_))
        }

        async fn verify<'a>(
            &'a self,
            config: &'a McpGatewayConfig,
            request: BearerVerificationRequest<'a>,
        ) -> Result<VerifiedBearerPrincipal, BearerAuthError> {
            match &config.auth_policy {
                BearerAuthPolicy::Verified(verifier) => verifier.verify(request).await,
                BearerAuthPolicy::DelegatedToUpstream => Err(BearerAuthError::Internal),
            }
        }
    }

    impl<V: BearerVerifier + Clone> BearerDispatch for V {
        fn requires_bearer(&self, _config: &McpGatewayConfig) -> bool {
            true
        }

        fn verify<'a>(
            &'a self,
            _config: &'a McpGatewayConfig,
            request: BearerVerificationRequest<'a>,
        ) -> impl Future<Output = Result<VerifiedBearerPrincipal, BearerAuthError>> + Send + 'a
        {
            BearerVerifier::verify(self, request)
        }
    }
}

/// Composable, stateless Tower [`Layer`] implementing the Streamable HTTP MCP security gateway.
#[derive(Debug, Clone)]
pub struct McpGatewayLayer<V = ErasedBearerVerifier> {
    config: Arc<McpGatewayConfig>,
    verifier: V,
}

impl McpGatewayLayer<ErasedBearerVerifier> {
    /// Creates an [`McpGatewayLayer`] from `config`.
    #[must_use]
    pub fn new(config: McpGatewayConfig) -> Self {
        Self {
            config: Arc::new(config),
            verifier: ErasedBearerVerifier,
        }
    }
}

impl<V> McpGatewayLayer<V>
where
    V: BearerVerifier + Clone,
{
    /// Creates an [`McpGatewayLayer`] with a statically dispatched [`BearerVerifier`].
    #[must_use]
    pub fn with_verifier(config: McpGatewayConfig, verifier: V) -> Self {
        Self {
            config: Arc::new(config),
            verifier,
        }
    }
}

impl<S, V> Layer<S> for McpGatewayLayer<V>
where
    V: sealed::BearerDispatch,
{
    type Service = McpGatewayService<S, V>;

    fn layer(&self, inner: S) -> Self::Service {
        McpGatewayService {
            inner,
            config: Arc::clone(&self.config),
            verifier: self.verifier.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`McpGatewayLayer`].
#[derive(Debug, Clone)]
pub struct McpGatewayService<S, V = ErasedBearerVerifier> {
    inner: S,
    config: Arc<McpGatewayConfig>,
    verifier: V,
}

impl<S, V> Service<Request<Body>> for McpGatewayService<S, V>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    V: sealed::BearerDispatch,
{
    type Response = Response;
    type Error = S::Error;
    type Future = ResponseFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        // 1. Strict Host / HTTP/2 :authority allowlist (DNS rebinding protection).
        let validated_host = match verify_request_host(&req, &self.config) {
            Ok(host) => host,
            Err(resp) => return ResponseFuture::immediate(Ok(enforce_no_store(resp))),
        };

        // 2. Strict Origin allowlist with explicit missing-Origin behavior.
        if let Err(resp) = verify_request_origin(&req, &self.config) {
            return ResponseFuture::immediate(Ok(enforce_no_store(resp)));
        }

        let method = req.method().clone();
        let path = req.uri().path().to_owned();

        // 3. Unconditionally reject ambient Cookie headers with 401 + WWW-Authenticate.
        if req.headers().contains_key(header::COOKIE) {
            emit_audit(
                self.config.audit_sink.as_ref(),
                SecurityAuditKind::ConflictingCredentials,
                &method,
                &path,
                req.extensions(),
                "ambient Cookie header rejected on MCP endpoint",
            );
            return ResponseFuture::immediate(Ok(enforce_no_store(cookie_rejection_response(
                &self.config,
                req.extensions(),
            ))));
        }

        // 4. Synchronous Bearer header syntax check when an explicit verifier is configured.
        let pending_bearer = if self.verifier.requires_bearer(&self.config) {
            match extract_optional_bearer_str(req.headers()) {
                Ok(Some(tok)) => Some(tok.to_owned()),
                Ok(None) => {
                    emit_audit(
                        self.config.audit_sink.as_ref(),
                        SecurityAuditKind::Custom("mcp_bearer_missing"),
                        &method,
                        &path,
                        req.extensions(),
                        "missing Authorization Bearer token",
                    );
                    return ResponseFuture::immediate(Ok(enforce_no_store(
                        ApiError::new(ApplicationError::unauthenticated(
                            "BEARER_TOKEN_REQUIRED",
                            "Bearer authentication is required",
                        ))
                        .with_no_store()
                        .with_header(
                            header::WWW_AUTHENTICATE,
                            self.config.base_www_authenticate.clone(),
                        )
                        .into_response_for_extensions(req.extensions()),
                    )));
                }
                Err(_) => {
                    emit_audit(
                        self.config.audit_sink.as_ref(),
                        SecurityAuditKind::Custom("mcp_bearer_malformed"),
                        &method,
                        &path,
                        req.extensions(),
                        "malformed or duplicate Authorization header",
                    );
                    return ResponseFuture::immediate(Ok(enforce_no_store(
                        ApiError::new(ApplicationError::unauthenticated(
                            "INVALID_BEARER_TOKEN",
                            "Authorization header is malformed or duplicate",
                        ))
                        .with_no_store()
                        .with_header(
                            header::WWW_AUTHENTICATE,
                            self.config.invalid_token_www_authenticate.clone(),
                        )
                        .into_response_for_extensions(req.extensions()),
                    )));
                }
            }
        } else {
            None
        };

        // 5. Upfront Content-Length validity and declared size limit check BEFORE buffering.
        if let Err(resp) =
            verify_content_length(req.headers(), req.extensions(), self.config.max_body_bytes)
        {
            emit_audit(
                self.config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_body_rejected"),
                &method,
                &path,
                req.extensions(),
                "request Content-Length invalid or exceeds MCP body limit",
            );
            return ResponseFuture::immediate(Ok(enforce_no_store(resp)));
        }

        let config = Arc::clone(&self.config);
        let problem_extensions = snapshot_problem_extensions(req.extensions());
        let check_tool_risk = config.tool_risk_registry.is_some() && method == Method::POST;

        // Fast streaming path when no Bearer verification and no tool-risk JSON inspection needed.
        if pending_bearer.is_none() && !check_tool_risk {
            let exceeded = Arc::new(AtomicBool::new(false));
            let (parts, body) = req.into_parts();
            let limited_body = TrackedLimitedBody {
                inner: Limited::new(body, config.max_body_bytes),
                exceeded: Arc::clone(&exceeded),
            };
            let limited_req = Request::from_parts(parts, Body::new(limited_body));
            let fut = self.inner.call(limited_req);
            return ResponseFuture::boxed(async move {
                let mut response = fut.await?;
                if exceeded.load(Ordering::Acquire) {
                    emit_audit(
                        config.audit_sink.as_ref(),
                        SecurityAuditKind::Custom("mcp_payload_too_large"),
                        &method,
                        &path,
                        &problem_extensions,
                        "streaming/chunked request body exceeded MCP limit",
                    );
                    response =
                        payload_too_large_response(config.max_body_bytes, &problem_extensions);
                }
                Ok(enforce_no_store(response))
            });
        }

        let verifier = self.verifier.clone();
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);

        ResponseFuture::boxed(async move {
            let mut req = req;

            if let Some(token) = pending_bearer {
                let verify_req = BearerVerificationRequest::new(
                    &token,
                    &method,
                    &path,
                    &validated_host,
                    config.metadata.resource(),
                );
                match verifier.verify(&config, verify_req).await {
                    Ok(principal) => {
                        req.extensions_mut().insert(principal);
                    }
                    Err(err) => {
                        return Ok(bearer_auth_rejection_response(
                            &config,
                            err,
                            &method,
                            &path,
                            req.extensions(),
                        ));
                    }
                }
            }

            // 6. Optional AiRiskTier::HumanOnlyCommit gate on bounded POST JSON-RPC payloads.
            if let Some(registry) = config.tool_risk_registry.as_ref()
                && method == Method::POST
            {
                let (parts, body) = req.into_parts();
                let collected = match Limited::new(body, config.max_body_bytes).collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(err) if err.downcast_ref::<LengthLimitError>().is_some() => {
                        emit_audit(
                            config.audit_sink.as_ref(),
                            SecurityAuditKind::Custom("mcp_payload_too_large"),
                            &method,
                            &path,
                            &problem_extensions,
                            "streaming/chunked request body exceeded MCP limit",
                        );
                        return Ok(enforce_no_store(payload_too_large_response(
                            config.max_body_bytes,
                            &problem_extensions,
                        )));
                    }
                    Err(_) => {
                        return Ok(enforce_no_store(
                            ApiError::new(ApplicationError::bad_request(
                                "INVALID_REQUEST_BODY",
                                "Failed to read request body",
                            ))
                            .with_no_store()
                            .into_response_for_extensions(&problem_extensions),
                        ));
                    }
                };

                if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&collected)
                    && let Err(rejection) = evaluate_jsonrpc_tool_risk(&json_val, registry)
                {
                    emit_audit(
                        config.audit_sink.as_ref(),
                        SecurityAuditKind::Custom("mcp_human_only_commit_blocked"),
                        &method,
                        &path,
                        &problem_extensions,
                        format!(
                            "autonomous MCP tools/call blocked for human_only_commit tool `{}`",
                            rejection.tool_name()
                        ),
                    );
                    let envelope = JsonRpcErrorEnvelope::human_confirmation_required(&rejection);
                    let mut response = Response::new(Body::from(envelope.to_json_bytes_lossy()));
                    *response.status_mut() = StatusCode::FORBIDDEN;
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    return Ok(enforce_no_store(response));
                }

                let forwarded = Request::from_parts(parts, Body::from(collected));
                let response = inner.call(forwarded).await?;
                return Ok(enforce_no_store(response));
            }

            // 7. Streaming bounded body path when tool-risk inspection is not active.
            let exceeded = Arc::new(AtomicBool::new(false));
            let (parts, body) = req.into_parts();
            let limited_body = TrackedLimitedBody {
                inner: Limited::new(body, config.max_body_bytes),
                exceeded: Arc::clone(&exceeded),
            };
            let limited_req = Request::from_parts(parts, Body::new(limited_body));
            let mut response = inner.call(limited_req).await?;
            if exceeded.load(Ordering::Acquire) {
                emit_audit(
                    config.audit_sink.as_ref(),
                    SecurityAuditKind::Custom("mcp_payload_too_large"),
                    &method,
                    &path,
                    &problem_extensions,
                    "streaming/chunked request body exceeded MCP limit",
                );
                response = payload_too_large_response(config.max_body_bytes, &problem_extensions);
            }
            Ok(enforce_no_store(response))
        })
    }
}

fn bearer_auth_rejection_response(
    config: &McpGatewayConfig,
    err: BearerAuthError,
    method: &Method,
    path: &str,
    extensions: &axum::http::Extensions,
) -> Response {
    match err {
        BearerAuthError::InvalidToken { detail } => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_bearer_invalid"),
                method,
                path,
                extensions,
                "bearer token rejected by verifier",
            );
            let mut app_err = ApplicationError::unauthenticated(
                "INVALID_BEARER_TOKEN",
                "Bearer token is invalid or expired",
            );
            if let Some(d) = detail {
                app_err = app_err.with_detail(d);
            }
            enforce_no_store(
                ApiError::new(app_err)
                    .with_no_store()
                    .with_header(
                        header::WWW_AUTHENTICATE,
                        config.invalid_token_www_authenticate.clone(),
                    )
                    .into_response_for_extensions(extensions),
            )
        }
        BearerAuthError::InsufficientScope { required_scope } => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_insufficient_scope"),
                method,
                path,
                extensions,
                "bearer token lacks required scope",
            );
            let www_auth = config.insufficient_scope_www_authenticate(required_scope.as_deref());
            enforce_no_store(
                ApiError::new(ApplicationError::forbidden(
                    "INSUFFICIENT_SCOPE",
                    "Bearer token lacks required scope",
                ))
                .with_no_store()
                .with_header(header::WWW_AUTHENTICATE, www_auth)
                .into_response_for_extensions(extensions),
            )
        }
        BearerAuthError::Forbidden { detail } => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_forbidden"),
                method,
                path,
                extensions,
                "authenticated principal forbidden",
            );
            let mut app_err = ApplicationError::forbidden("FORBIDDEN", "Access is forbidden");
            if let Some(d) = detail {
                app_err = app_err.with_detail(d);
            }
            enforce_no_store(
                ApiError::new(app_err)
                    .with_no_store()
                    .into_response_for_extensions(extensions),
            )
        }
        BearerAuthError::ServiceUnavailable => bearer_5xx_rejection_response(
            config,
            extensions,
            method,
            path,
            "mcp_bearer_unavailable",
            "bearer verifier service unavailable",
            ApplicationError::unavailable("SERVICE_UNAVAILABLE", "Service Unavailable"),
        ),
        BearerAuthError::Internal => bearer_5xx_rejection_response(
            config,
            extensions,
            method,
            path,
            "mcp_bearer_internal_error",
            "bearer verifier internal error",
            ApplicationError::internal("INTERNAL_ERROR", "Internal Server Error"),
        ),
    }
}

/// Wraps an Axum [`Router`] with `svrkit-axum`'s [`apply_body_limit_layer`] and [`McpGatewayLayer`].
pub fn with_mcp_gateway<S>(router: Router<S>, config: McpGatewayConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let max_body_bytes = config.max_body_bytes();
    let limited = apply_body_limit_layer(router, Some(max_body_bytes));
    limited.layer(McpGatewayLayer::new(config))
}

/// Wraps an Axum [`Router`] with `svrkit-axum`'s [`apply_body_limit_layer`] and a statically
/// dispatched [`McpGatewayLayer::with_verifier`].
pub fn with_mcp_gateway_verifier<S, V>(
    router: Router<S>,
    config: McpGatewayConfig,
    verifier: V,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    V: BearerVerifier + Clone,
{
    let max_body_bytes = config.max_body_bytes();
    let limited = apply_body_limit_layer(router, Some(max_body_bytes));
    limited.layer(McpGatewayLayer::with_verifier(config, verifier))
}

fn verify_request_host(
    req: &Request<Body>,
    config: &McpGatewayConfig,
) -> Result<AllowedHost, Response> {
    let method = req.method();
    let path = req.uri().path();
    let host_header = match single_header(req.headers(), header::HOST) {
        Ok(val) => val,
        Err(SingleHeaderError::Duplicate) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_host_rejected"),
                method,
                path,
                req.extensions(),
                "duplicate Host header rejected",
            );
            return Err(ApiError::new(
                ApplicationError::forbidden("HOST_NOT_ALLOWED", "Request host is not allowed")
                    .with_detail("Duplicate Host header is not allowed"),
            )
            .with_no_store()
            .into_response_for_extensions(req.extensions()));
        }
        Err(SingleHeaderError::InvalidText) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::Custom("mcp_host_rejected"),
                method,
                path,
                req.extensions(),
                "invalid Host header text rejected",
            );
            return Err(ApiError::new(
                ApplicationError::forbidden("HOST_NOT_ALLOWED", "Request host is not allowed")
                    .with_detail("Host header contains invalid characters"),
            )
            .with_no_store()
            .into_response_for_extensions(req.extensions()));
        }
    };

    let uri_authority = req
        .uri()
        .authority()
        .map(axum::http::uri::Authority::as_str);

    evaluate_host_and_authority(host_header, uri_authority, &config.allowed_hosts).map_err(|err| {
        let detail = match err {
            HostCheckError::MissingHost => "Missing Host header and HTTP/2 :authority",
            HostCheckError::MalformedHost => "Host header or HTTP/2 :authority is malformed",
            HostCheckError::HostAuthorityMismatch => "Host header does not match HTTP/2 :authority",
            HostCheckError::HostNotAllowed => "Host or HTTP/2 :authority is not in allowlist",
        };
        emit_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::Custom("mcp_host_rejected"),
            method,
            path,
            req.extensions(),
            detail,
        );
        ApiError::new(
            ApplicationError::forbidden("HOST_NOT_ALLOWED", "Request host is not allowed")
                .with_detail(detail),
        )
        .with_no_store()
        .into_response_for_extensions(req.extensions())
    })
}

fn bearer_5xx_rejection_response(
    config: &McpGatewayConfig,
    extensions: &axum::http::Extensions,
    method: &Method,
    path: &str,
    audit_kind: &'static str,
    audit_detail: &'static str,
    app_err: ApplicationError,
) -> Response {
    emit_audit(
        config.audit_sink.as_ref(),
        SecurityAuditKind::Custom(audit_kind),
        method,
        path,
        extensions,
        audit_detail,
    );
    enforce_no_store(
        ApiError::new(app_err)
            .with_no_store()
            .into_response_for_extensions(extensions),
    )
}

fn cookie_rejection_response(
    config: &McpGatewayConfig,
    extensions: &axum::http::Extensions,
) -> Response {
    let api_err = match config.error_policy.cookie_rejection() {
        Some(spec) => {
            let mut api_err = ApiError::new(ApplicationError::unauthenticated(
                spec.code().to_owned(),
                spec.title().to_owned(),
            ));
            if let Some(problem_type) = spec.problem_type() {
                api_err = api_err.with_problem_type(problem_type.to_owned());
            }
            api_err
        }
        None => ApiError::new(ApplicationError::unauthenticated(
            "COOKIE_NOT_ALLOWED",
            "Cookie authentication is not allowed on MCP endpoints",
        )),
    };

    api_err
        .with_no_store()
        .with_header(
            header::WWW_AUTHENTICATE,
            config.base_www_authenticate.clone(),
        )
        .into_response_for_extensions(extensions)
}

fn origin_rejection_response(
    extensions: &axum::http::Extensions,
    detail: &'static str,
) -> Response {
    ApiError::new(
        ApplicationError::forbidden("ORIGIN_NOT_ALLOWED", "Request origin is not allowed")
            .with_detail(detail),
    )
    .with_no_store()
    .into_response_for_extensions(extensions)
}

fn verify_request_origin(req: &Request<Body>, config: &McpGatewayConfig) -> Result<(), Response> {
    let method = req.method();
    let path = req.uri().path();
    let extensions = req.extensions();
    let origin_header = match single_header(req.headers(), header::ORIGIN) {
        Ok(val) => val,
        Err(SingleHeaderError::Duplicate) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::OriginRejected,
                method,
                path,
                extensions,
                "duplicate Origin header rejected",
            );
            return Err(origin_rejection_response(
                extensions,
                "Duplicate Origin header is not allowed",
            ));
        }
        Err(SingleHeaderError::InvalidText) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::OriginRejected,
                method,
                path,
                extensions,
                "invalid Origin header text rejected",
            );
            return Err(origin_rejection_response(
                extensions,
                "Origin header contains invalid characters",
            ));
        }
    };

    evaluate_mcp_origin(origin_header, &config.origin_policy).map_err(|err| {
        let detail = match err {
            OriginCheckError::MissingOrigin => "Origin header is required",
            OriginCheckError::MalformedOrigin => "Origin header is malformed",
            OriginCheckError::OriginNotAllowed => "Origin header is not in allowlist",
        };
        emit_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::OriginRejected,
            method,
            path,
            extensions,
            detail,
        );
        origin_rejection_response(extensions, detail)
    })
}

fn verify_content_length(
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    max_bytes: usize,
) -> Result<(), Response> {
    if headers.contains_key(header::TRANSFER_ENCODING)
        && headers.contains_key(header::CONTENT_LENGTH)
    {
        return Err(ApiError::new(ApplicationError::bad_request(
            "INVALID_CONTENT_LENGTH",
            "Transfer-Encoding and Content-Length must not both be present",
        ))
        .with_no_store()
        .into_response_for_extensions(extensions));
    }

    let raw = match single_header(headers, header::CONTENT_LENGTH) {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(()),
        Err(SingleHeaderError::Duplicate | SingleHeaderError::InvalidText) => {
            return Err(ApiError::new(ApplicationError::bad_request(
                "INVALID_CONTENT_LENGTH",
                "Invalid or duplicate Content-Length header",
            ))
            .with_no_store()
            .into_response_for_extensions(extensions));
        }
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::new(ApplicationError::bad_request(
            "INVALID_CONTENT_LENGTH",
            "Invalid Content-Length header",
        ))
        .with_no_store()
        .into_response_for_extensions(extensions));
    }

    match trimmed.parse::<usize>() {
        Ok(len) if len <= max_bytes => Ok(()),
        _ => Err(payload_too_large_response(max_bytes, extensions)),
    }
}

fn snapshot_problem_extensions(src: &axum::http::Extensions) -> axum::http::Extensions {
    let mut dst = axum::http::Extensions::new();
    if let Some(policy) = src.get::<ProblemPolicy>() {
        dst.insert(policy.clone());
    }
    if let Some(ctx) = src.get::<RequestContext>() {
        dst.insert(ctx.clone());
    }
    dst
}

fn payload_too_large_response(max_bytes: usize, extensions: &axum::http::Extensions) -> Response {
    ApiError::new(
        ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
            .with_detail(format!("Request body exceeds maximum of {max_bytes} bytes")),
    )
    .with_no_store()
    .into_response_for_extensions(extensions)
}

fn enforce_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn emit_audit(
    sink: Option<&Arc<dyn SecurityAuditSink>>,
    kind: SecurityAuditKind,
    method: &Method,
    path: &str,
    extensions: &axum::http::Extensions,
    detail: impl Into<Cow<'static, str>>,
) {
    if let Some(sink) = sink {
        let correlation_id = extensions
            .get::<RequestContext>()
            .map(|ctx| ctx.correlation_id().to_owned());
        sink.record(&SecurityAuditEvent {
            kind,
            method: method.as_str().to_owned(),
            path: path.to_owned(),
            correlation_id,
            detail: detail.into(),
        });
    }
}

/// Streaming body wrapper tracking [`LengthLimitError`] so chunked/streaming bodies exceeding
/// `max_body_bytes` deterministically produce `413 PAYLOAD_TOO_LARGE`.
struct TrackedLimitedBody {
    inner: Limited<Body>,
    exceeded: Arc<AtomicBool>,
}

impl HttpBody for TrackedLimitedBody {
    type Data = axum::body::Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Err(ref err))) = poll
            && err.downcast_ref::<LengthLimitError>().is_some()
        {
            self.exceeded.store(true, Ordering::Release);
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
