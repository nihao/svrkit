//! Fail-safe RFC 9457 [`ApiError`] wrapping [`svrkit_core::ApplicationError`] with zero
//! `tokio::task_local!`.
//!
//! [`ApiError::into_response`] immediately renders a fail-closed default RFC 9457
//! `application/problem+json` response (safe even on a bare `axum::Router` without outer
//! middleware!) and attaches both `Arc<dyn SafeDiagnosticError>` and an internal
//! diagnostic extension into `Response::extensions_mut()` so outer
//! [`crate::layer::RequestContextLayer`] logs `5xx` diagnostics once with redaction and
//! re-renders Problem Details according to the configured [`ProblemPolicy`] and `correlationId`.

use std::borrow::Cow;
use std::sync::Arc;

use crate::layer::{
    DiagnosticErrorExtension, RequestContext, RequestContextConfig, RequestContextLayer,
    RequestContextService, build_problem_observation, redactor_addr, serialize_problem_bytes,
};
use crate::protocol::problem::{HEADER_CORRELATION_ID, PROBLEM_JSON_CONTENT_TYPE};
use crate::protocol::{
    ProblemPolicy, ProblemRenderOptions, TraceIds, render_problem_with_options, resolve_status_code,
};
use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use svrkit_core::{ApplicationError, DiagnosticRedactor, SafeDiagnosticError};
use tower::Layer;

#[derive(Debug)]
struct ApiErrorInner {
    error: ApplicationError,
    policy: Option<ProblemPolicy>,
    trace_ids: Option<TraceIds>,
    explicit_request_id: Option<String>,
    render_options: ProblemRenderOptions,
    redactor: Option<DiagnosticRedactor>,
    no_store: bool,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Axum HTTP error responder wrapping [`svrkit_core::ApplicationError`] (orphan-rule local newtype).
///
/// Renders fail-closed RFC 9457 `application/problem+json` immediately via
/// [`crate::protocol::render_problem_with_options`], and attaches `Arc<dyn SafeDiagnosticError>`
/// and [`ProblemObservation`] into response extensions so outer
/// [`RequestContextLayer`] can log `5xx` once and re-render with application [`ProblemPolicy`]
/// and request `correlationId`.
///
/// # Examples
///
/// ```
/// use axum::http::StatusCode;
/// use svrkit_core::ApplicationError;
/// use svrkit_web::ApiError;
///
/// let public_err = ApiError::new(ApplicationError::bad_request("INVALID_INPUT", "Bad input"))
///     .with_status(StatusCode::UNPROCESSABLE_ENTITY)
///     .with_problem_type("about:blank")
///     .with_request_id("req-1");
/// assert_eq!(public_err.status(), StatusCode::UNPROCESSABLE_ENTITY);
///
/// let internal_err = ApiError::new(ApplicationError::internal("SQL_ERR", "secret"))
///     .with_status(StatusCode::BAD_REQUEST);
/// assert_eq!(internal_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
/// ```
#[derive(Debug)]
pub struct ApiError(Box<ApiErrorInner>);

impl ApiError {
    /// Wraps an [`ApplicationError`] for HTTP Problem Details rendering.
    #[must_use]
    pub fn new(error: ApplicationError) -> Self {
        Self(Box::new(ApiErrorInner {
            error,
            policy: None,
            trace_ids: None,
            explicit_request_id: None,
            render_options: ProblemRenderOptions::new(),
            redactor: None,
            no_store: false,
            extra_headers: Vec::new(),
        }))
    }

    /// Creates a `400 Bad Request` Problem Details error.
    #[must_use]
    pub fn bad_request(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::bad_request(code, title))
    }

    /// Creates a `401 Unauthorized` Problem Details error with `Cache-Control: no-store`.
    #[must_use]
    pub fn unauthenticated(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::unauthenticated(code, title)).with_no_store()
    }

    /// Creates a `403 Forbidden` Problem Details error with `Cache-Control: no-store`.
    #[must_use]
    pub fn forbidden(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::forbidden(code, title)).with_no_store()
    }

    /// Creates a `404 Not Found` Problem Details error.
    #[must_use]
    pub fn not_found(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::not_found(code, title))
    }

    /// Creates a `409 Conflict` Problem Details error.
    #[must_use]
    pub fn conflict(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::conflict(code, title))
    }

    /// Creates a `412 Precondition Failed` Problem Details error.
    #[must_use]
    pub fn precondition_failed(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::precondition_failed(code, title))
    }

    /// Creates a `413 Payload Too Large` Problem Details error.
    #[must_use]
    pub fn payload_too_large(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::payload_too_large(code, title))
    }

    /// Creates a `422 Unprocessable Entity` validation Problem Details error.
    #[must_use]
    pub fn unprocessable(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::validation(code, title))
    }

    /// Creates a fail-closed `500 Internal Server Error` (never exposes `title`/`detail` externally).
    #[must_use]
    pub fn internal(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ApplicationError::internal(code, title))
    }

    /// Attaches a human-readable RFC 9457 `detail` string (automatically stripped on `5xx`).
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<Cow<'static, str>>) -> Self {
        let placeholder = ApplicationError::internal("PLACEHOLDER", "");
        let err = std::mem::replace(&mut self.0.error, placeholder);
        self.0.error = err.with_detail(detail);
        self
    }

    /// Overrides the [`ProblemPolicy`] used when rendering this error.
    #[must_use]
    pub fn with_policy(mut self, policy: ProblemPolicy) -> Self {
        self.0.policy = Some(policy);
        self
    }

    /// Overrides the [`TraceIds`] used when rendering this error.
    #[must_use]
    pub fn with_trace_ids(mut self, trace_ids: TraceIds) -> Self {
        self.0.trace_ids = Some(trace_ids);
        self
    }

    /// Sets an explicit HTTP `requestId` field on the rendered Problem Details document.
    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.0.explicit_request_id = Some(request_id.into());
        self
    }

    /// Overrides the rendered HTTP [`StatusCode`] subject to `protocol::problem` fail-closed rules.
    #[must_use]
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.0.render_options = self.0.render_options.with_status_override(status.as_u16());
        self
    }

    /// Overrides the RFC 9457 `type` URI for public `4xx` responses.
    #[must_use]
    pub fn with_problem_type(mut self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        self.0.render_options = self.0.render_options.with_problem_type(problem_type);
        self
    }

    /// Replaces the [`ProblemRenderOptions`] forwarded to [`render_problem_with_options`].
    #[must_use]
    pub fn with_render_options(mut self, options: ProblemRenderOptions) -> Self {
        self.0.render_options = options;
        self
    }

    /// Sets a [`DiagnosticRedactor`] for populating [`ProblemObservation::safe_diagnostic`].
    #[must_use]
    pub fn with_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.0.redactor = Some(redactor);
        self
    }

    /// Adds `Cache-Control: no-store` to the rendered problem response.
    #[must_use]
    pub fn with_no_store(mut self) -> Self {
        self.0.no_store = true;
        self
    }

    /// Appends an additional response header (for example `Allow`, `Retry-After`, or
    /// `WWW-Authenticate`) to the rendered problem response.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.0.extra_headers.push((name, value));
        self
    }

    /// Resolves the effective HTTP [`StatusCode`] for this error.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        let code = resolve_status_code(&self.0.error, self.0.render_options.status_override);
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// Returns a shared reference to the underlying [`ApplicationError`].
    #[must_use]
    pub fn error(&self) -> &ApplicationError {
        &self.0.error
    }

    /// Unwraps the underlying [`ApplicationError`].
    #[must_use]
    pub fn into_error(self) -> ApplicationError {
        self.0.error
    }
}

/// Ergonomic extension trait converging any `Result<T, E>` where `E: Into<ApplicationError>` into
/// `Result<T, ApiError>` in a single `.into_api()?` call.
pub trait IntoApiResult<T> {
    /// Converts `Err(e)` into `Err(ApiError::new(e.into()))`.
    fn into_api(self) -> Result<T, ApiError>;
}

impl<T, E> IntoApiResult<T> for Result<T, E>
where
    E: Into<ApplicationError>,
{
    fn into_api(self) -> Result<T, ApiError> {
        self.map_err(|err| ApiError::new(err.into()))
    }
}

impl ApiError {
    /// Renders this error explicitly against `policy` and `trace_ids` and attaches fail-safe
    /// diagnostic extensions.
    #[must_use]
    pub fn into_response_with(self, policy: &ProblemPolicy, trace_ids: &TraceIds) -> Response {
        let mut this = self;
        if this.0.policy.is_none() {
            this.0.policy = Some(policy.clone());
        }
        if this.0.trace_ids.is_none() {
            this.0.trace_ids = Some(trace_ids.clone());
        }
        let redactor = this.0.redactor;
        this.render_into_response(policy, trace_ids, redactor, true)
    }

    /// Renders this error using any [`ProblemPolicy`], [`DiagnosticRedactor`], or
    /// [`RequestContext`] attached to `extensions`, falling back cleanly to fail-closed defaults.
    ///
    /// Ambient values borrowed from `extensions` are used only for this initial render and cached
    /// as `rendered_for_context` — they never overwrite caller-specified `ApiError::with_*`
    /// overrides, so an outer [`RequestContextLayer`] with a different policy or redactor can
    /// still re-render cleanly.
    #[must_use]
    pub fn into_response_for_extensions(self, extensions: &axum::http::Extensions) -> Response {
        let ext_policy = extensions.get::<ProblemPolicy>();
        let ext_ctx = extensions.get::<RequestContext>();
        let ext_redactor = extensions.get::<DiagnosticRedactor>().copied();

        let has_policy = self.0.policy.is_some() || ext_policy.is_some();
        let has_trace = self.0.trace_ids.is_some() || ext_ctx.is_some();
        let rendered_for_context = has_policy && has_trace;

        let policy = self
            .0
            .policy
            .clone()
            .or_else(|| ext_policy.cloned())
            .unwrap_or_default();
        let trace_ids = self
            .0
            .trace_ids
            .clone()
            .or_else(|| ext_ctx.map(RequestContext::to_trace_ids))
            .unwrap_or_else(|| TraceIds::new(""));
        let redactor = self.0.redactor.or(ext_redactor);

        self.render_into_response(&policy, &trace_ids, redactor, rendered_for_context)
    }

    fn render_into_response(
        self,
        policy: &ProblemPolicy,
        trace_ids: &TraceIds,
        redactor: Option<DiagnosticRedactor>,
        rendered_for_context: bool,
    ) -> Response {
        let inner = *self.0;
        let effective_trace_ids = match &inner.explicit_request_id {
            Some(req_id) => Cow::Owned(trace_ids.clone().with_explicit_request_id(req_id.clone())),
            None => Cow::Borrowed(trace_ids),
        };
        let doc = render_problem_with_options(
            &inner.error,
            effective_trace_ids.as_ref(),
            policy,
            &inner.render_options,
        );
        let (final_status, body_bytes) = serialize_problem_bytes(&doc);
        let mut response = Response::new(Body::from(body_bytes));
        *response.status_mut() = final_status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        let corr = doc.correlation_id.trim();
        if !corr.is_empty()
            && let Ok(value) = HeaderValue::from_str(corr)
        {
            response
                .headers_mut()
                .insert(HeaderName::from_static(HEADER_CORRELATION_ID), value);
        }

        if inner.no_store {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        for (name, value) in inner.extra_headers {
            response.headers_mut().insert(name, value);
        }

        let observation = build_problem_observation(&inner.error, &doc, redactor);
        let arc_err = Arc::new(inner.error);
        let cloned_err = Arc::clone(&arc_err);
        let safe_diag_err: Arc<dyn SafeDiagnosticError> = cloned_err;
        let mut diag_ext =
            DiagnosticErrorExtension::from_application_error(arc_err, inner.render_options)
                .with_explicit_request_id(inner.explicit_request_id)
                .with_explicit_policy(inner.policy)
                .with_explicit_trace_ids(inner.trace_ids)
                .with_explicit_redactor(inner.redactor);
        if rendered_for_context {
            diag_ext = diag_ext.with_rendered_for_context(
                policy.clone(),
                effective_trace_ids.into_owned(),
                redactor_addr(redactor),
            );
        }

        let exts = response.extensions_mut();
        exts.insert(safe_diag_err);
        exts.insert(diag_ext);
        exts.insert(observation);

        response
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let rendered_for_context = self.0.policy.is_some() && self.0.trace_ids.is_some();
        let policy = self.0.policy.clone().unwrap_or_default();
        let trace_ids = self
            .0
            .trace_ids
            .clone()
            .unwrap_or_else(|| TraceIds::new(""));
        let redactor = self.0.redactor;
        self.render_into_response(&policy, &trace_ids, redactor, rendered_for_context)
    }
}

impl<E> From<E> for ApiError
where
    E: Into<ApplicationError>,
{
    fn from(error: E) -> Self {
        Self::new(error.into())
    }
}

/// Zero-`task_local!`, zero-`Box::pin` Tower [`Layer`] applying a [`ProblemPolicy`] (and
/// optional [`DiagnosticRedactor`]) via [`RequestContextLayer`] without creating a trace span.
#[derive(Debug, Clone)]
pub struct ProblemPolicyLayer {
    inner: RequestContextLayer,
}

impl ProblemPolicyLayer {
    /// Creates a new [`ProblemPolicyLayer`] with `policy`.
    #[must_use]
    pub fn new(policy: ProblemPolicy) -> Self {
        let mut cfg = RequestContextConfig::new();
        cfg.problem_policy = policy;
        cfg.http_trace = false;
        Self {
            inner: RequestContextLayer::new(cfg),
        }
    }

    /// Attaches a [`DiagnosticRedactor`] for safe server error diagnostics.
    #[must_use]
    pub fn with_redactor(self, redactor: DiagnosticRedactor) -> Self {
        let mut cfg = self.inner.config().clone();
        cfg.diagnostic_redactor = Some(redactor);
        Self {
            inner: RequestContextLayer::new(cfg),
        }
    }
}

impl<S> Layer<S> for ProblemPolicyLayer {
    type Service = RequestContextService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        self.inner.layer(inner)
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use crate::layer::ProblemObservation;

    use super::*;

    #[tokio::test]
    async fn api_error_renders_fail_closed_5xx_and_attaches_diagnostic_extensions()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = ProblemPolicy::new("urn:acme:problem:")
            .with_include_request_id(true)
            .with_fallback_5xx_title("Safe server error");
        let trace = TraceIds::new("corr-err-1").with_external_request_id("req-ext-1");

        let err = ApplicationError::internal("DB_CRASH", "postgres://secret@10.0.0.1")
            .with_detail("raw password=leaked");

        let api_err = ApiError::new(err)
            .with_status(StatusCode::BAD_REQUEST)
            .with_problem_type("urn:secret:leak")
            .with_no_store();
        assert_eq!(api_err.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let resp = api_err.into_response_with(&policy, &trace);

        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            resp.extensions()
                .get::<Arc<dyn SafeDiagnosticError>>()
                .is_some()
        );
        assert!(
            resp.extensions()
                .get::<DiagnosticErrorExtension>()
                .is_some()
        );
        let obs = resp
            .extensions()
            .get::<ProblemObservation>()
            .ok_or("missing ProblemObservation")?
            .clone();
        assert_eq!(obs.status, 500);
        assert_eq!(obs.code, "INTERNAL_ERROR");
        assert!(obs.is_server_error);

        let body = to_bytes(resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(json.get("status").and_then(|v| v.as_u64()), Some(500));
        assert_eq!(
            json.get("code").and_then(|v| v.as_str()),
            Some("INTERNAL_ERROR")
        );
        assert_eq!(
            json.get("type").and_then(|v| v.as_str()),
            Some("urn:acme:problem:internal_error")
        );
        assert!(json.get("detail").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn bare_into_response_fails_closed_without_outer_middleware()
    -> Result<(), Box<dyn std::error::Error>> {
        let resp = ApiError::new(
            ApplicationError::internal("RAW_SQL", "secret_host=10.0.0.1")
                .with_detail("secret_password=abc"),
        )
        .into_response();

        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        let body = to_bytes(resp.into_body(), 4096).await?;
        let text = std::str::from_utf8(&body)?;
        assert!(!text.contains("secret_host"));
        assert!(!text.contains("secret_password"));
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(
            json.get("code").and_then(|v| v.as_str()),
            Some("INTERNAL_ERROR")
        );
        Ok(())
    }
}
