//! Unified RFC 9457 [`ApiError`] wrapping [`svrkit_core::ApplicationError`], task-local and
//! explicit [`ProblemPolicy`] / [`TraceIds`] / [`ProblemRenderOptions`] rendering, and
//! [`ProblemObservation`] metadata.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use svrkit_core::{
    ApplicationError, DataIntegrityError, DiagnosticRedactor, ErrorKind, IdFormatError,
    IdempotencyKeyError, ValidationErrors, format_safe_diagnostic,
};
use svrkit_http::{
    ProblemPolicy, ProblemRenderOptions, TraceIds, render_problem_with_options, resolve_status_code,
};
use svrkit_runtime::clock::EpochClock;
use tower::{Layer, Service};

use crate::observation::{ObservedContext, current_observed_context, generate_correlation_id};
use crate::problem::problem_json_response;

tokio::task_local! {
    /// Active per-request [`ProblemPolicy`] scoped by [`ProblemPolicyLayer`] and
    /// [`crate::observation::with_observation`].
    pub static CURRENT_PROBLEM_POLICY: ProblemPolicy;

    /// Optional active [`DiagnosticRedactor`] scoped alongside [`CURRENT_PROBLEM_POLICY`].
    pub static CURRENT_DIAGNOSTIC_REDACTOR: Option<DiagnosticRedactor>;
}

/// Returns the active task-local [`ProblemPolicy`], or [`ProblemPolicy::default`] when outside
/// a scoped request.
#[must_use]
pub fn current_problem_policy() -> ProblemPolicy {
    CURRENT_PROBLEM_POLICY
        .try_with(Clone::clone)
        .unwrap_or_default()
}

/// Returns the active task-local [`DiagnosticRedactor`], if configured for the current request.
#[must_use]
pub fn current_diagnostic_redactor() -> Option<DiagnosticRedactor> {
    CURRENT_DIAGNOSTIC_REDACTOR.try_with(|r| *r).ok().flatten()
}

/// Executes `fut` with `policy` and optional `redactor` bound to task-local storage.
pub async fn scope_problem_policy<F: Future>(
    policy: ProblemPolicy,
    redactor: Option<DiagnosticRedactor>,
    fut: F,
) -> F::Output {
    CURRENT_PROBLEM_POLICY
        .scope(policy, CURRENT_DIAGNOSTIC_REDACTOR.scope(redactor, fut))
        .await
}

/// Builds [`TraceIds`] from an active [`ObservedContext`].
#[must_use]
pub fn trace_ids_from_observed_context(ctx: &ObservedContext) -> TraceIds {
    let mut trace = TraceIds::new(ctx.correlation_id.clone());
    if let Some(ext) = &ctx.external_request_id {
        trace = trace.with_external_request_id(ext.clone());
    }
    trace
}

/// Structured, fail-closed error observation attached to HTTP response extensions by [`ApiError`].
///
/// Allows [`crate::observation::ObservationHook::on_response`] and downstream telemetry to inspect
/// error classification and redacted diagnostics without reparsing response JSON bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemObservation {
    pub status: u16,
    pub kind: ErrorKind,
    pub code: String,
    pub title: String,
    pub problem_type: String,
    pub is_server_error: bool,
    pub is_corrupt_fact: bool,
    pub safe_diagnostic: Option<String>,
}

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
/// Renders fail-closed RFC 9457 `application/problem+json` via
/// [`svrkit_http::render_problem_with_options`], resolving [`ProblemPolicy`] and [`TraceIds`]
/// either from explicit builder overrides or from the active request observation context, and
/// attaches [`ProblemObservation`] to response extensions.
///
/// HTTP-only presentation options ([`Self::with_status`], [`Self::with_problem_type`],
/// [`Self::with_request_id`], [`Self::with_request_id_fallback`], [`Self::with_render_options`])
/// live exclusively on this HTTP adapter while delegating all fail-closed projection invariants to
/// `svrkit-http` (`5xx` and [`DataIntegrityError`] responses can never be downgraded or leaked).
///
/// # Examples
///
/// ```
/// use axum::http::StatusCode;
/// use svrkit_axum::response::ApiError;
/// use svrkit_core::ApplicationError;
///
/// // Public 4xx errors support explicit HTTP overrides:
/// let public_err = ApiError::new(ApplicationError::bad_request("INVALID_INPUT", "Bad input"))
///     .with_status(StatusCode::UNPROCESSABLE_ENTITY)
///     .with_problem_type("about:blank")
///     .with_request_id("req-1");
/// assert_eq!(public_err.status(), StatusCode::UNPROCESSABLE_ENTITY);
///
/// // Internal 5xx errors fail closed and cannot be downgraded below 500:
/// let internal_err = ApiError::new(ApplicationError::internal("SQL_ERR", "secret"))
///     .with_status(StatusCode::BAD_REQUEST);
/// assert_eq!(internal_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
/// ```
///
/// Internally boxed so `Result<T, ApiError>` keeps a small pointer-sized error representation.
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
    ///
    /// Takes precedence over external `x-request-id` and fallback values whenever
    /// [`ProblemPolicy::include_request_id`] is enabled.
    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.0.explicit_request_id = Some(request_id.into());
        self
    }

    /// Overrides the rendered HTTP [`StatusCode`] subject to `svrkit-http` fail-closed rules:
    /// values outside `400..=599` are ignored, internal `5xx` and [`DataIntegrityError`] errors
    /// can never be downgraded below `500`, and promoting a `4xx` error to `5xx` applies full
    /// fail-closed `5xx` redaction.
    #[must_use]
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.0.render_options = self.0.render_options.with_status_override(status.as_u16());
        self
    }

    /// Overrides the RFC 9457 `type` URI for public `4xx` responses.
    ///
    /// Ignored for `5xx` and [`DataIntegrityError`] responses by `svrkit-http`.
    #[must_use]
    pub fn with_problem_type(mut self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        self.0.render_options = self.0.render_options.with_problem_type(problem_type);
        self
    }

    /// Controls whether `requestId` falls back to `correlationId` when
    /// [`ProblemPolicy::include_request_id`] is enabled and no explicit/external request ID is
    /// present.
    #[must_use]
    pub fn with_request_id_fallback(mut self, include: bool) -> Self {
        self.0.render_options = self.0.render_options.with_request_id_fallback(include);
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

    /// Resolves the effective HTTP [`StatusCode`] for this error via
    /// [`svrkit_http::resolve_status_code`].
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
///
/// Rust's orphan and coherence rules prevent transitive `From<E> for ApiError` across crate
/// boundaries; `.into_api()` closes that gap without boilerplate `.map_err(|e| ApiError::new(e.into()))?`.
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
    /// Renders this error explicitly against `policy` and `trace_ids` without consulting
    /// task-local context.
    #[must_use]
    pub fn into_response_with(self, policy: &ProblemPolicy, trace_ids: &TraceIds) -> Response {
        let inner = *self.0;
        let effective_trace_ids = match inner.explicit_request_id {
            Some(req_id) => Cow::Owned(trace_ids.clone().with_explicit_request_id(req_id)),
            None => Cow::Borrowed(trace_ids),
        };
        let doc = render_problem_with_options(
            &inner.error,
            effective_trace_ids.as_ref(),
            policy,
            &inner.render_options,
        );
        let status = StatusCode::from_u16(doc.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = problem_json_response(status, Some(&doc.correlation_id), &doc);

        if inner.no_store {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        for (name, value) in inner.extra_headers {
            response.headers_mut().insert(name, value);
        }

        let is_server_error = doc.status >= 500 || inner.error.is_internal();
        let redactor = inner.redactor.or_else(current_diagnostic_redactor);
        let safe_diagnostic = if is_server_error || inner.error.is_corrupt_fact() {
            Some(format_safe_diagnostic(&inner.error, redactor))
        } else {
            inner
                .error
                .diagnostic_source()
                .map(|src| format_safe_diagnostic(src, redactor))
        };

        response.extensions_mut().insert(ProblemObservation {
            status: doc.status,
            kind: inner.error.kind(),
            code: doc.code,
            title: doc.title,
            problem_type: doc.problem_type,
            is_server_error,
            is_corrupt_fact: inner.error.is_corrupt_fact(),
            safe_diagnostic,
        });

        response
    }

    /// Renders this error using any [`ProblemPolicy`] or [`ObservedContext`] attached to
    /// `extensions`, falling back to task-local context and defaults.
    #[must_use]
    pub fn into_response_for_extensions(mut self, extensions: &axum::http::Extensions) -> Response {
        if self.0.policy.is_none()
            && let Some(policy) = extensions.get::<ProblemPolicy>()
        {
            self.0.policy = Some(policy.clone());
        }
        if self.0.trace_ids.is_none()
            && let Some(ctx) = extensions.get::<ObservedContext>()
        {
            self.0.trace_ids = Some(trace_ids_from_observed_context(ctx));
        }
        self.into_response()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let policy = self.0.policy.clone().unwrap_or_else(current_problem_policy);
        let trace_ids = self.0.trace_ids.clone().unwrap_or_else(|| {
            current_observed_context()
                .map(|ctx| trace_ids_from_observed_context(&ctx))
                .unwrap_or_else(|| {
                    TraceIds::new(generate_correlation_id(EpochClock::system().now_millis()))
                })
        });
        self.into_response_with(&policy, &trace_ids)
    }
}

impl From<ApplicationError> for ApiError {
    fn from(error: ApplicationError) -> Self {
        Self::new(error)
    }
}

impl From<ValidationErrors> for ApiError {
    fn from(errors: ValidationErrors) -> Self {
        Self::new(ApplicationError::from(errors))
    }
}

impl From<DataIntegrityError> for ApiError {
    fn from(fact: DataIntegrityError) -> Self {
        Self::new(ApplicationError::from(fact))
    }
}

impl From<IdempotencyKeyError> for ApiError {
    fn from(err: IdempotencyKeyError) -> Self {
        Self::new(ApplicationError::from(err))
    }
}

impl From<IdFormatError> for ApiError {
    fn from(err: IdFormatError) -> Self {
        Self::new(ApplicationError::from(err))
    }
}

/// Tower [`Layer`] injecting a [`ProblemPolicy`] (and optional [`DiagnosticRedactor`]) into both
/// request extensions and [`CURRENT_PROBLEM_POLICY`] task-local storage.
#[derive(Debug, Clone)]
pub struct ProblemPolicyLayer {
    policy: ProblemPolicy,
    redactor: Option<DiagnosticRedactor>,
}

impl ProblemPolicyLayer {
    /// Creates a new [`ProblemPolicyLayer`] with `policy`.
    #[must_use]
    pub const fn new(policy: ProblemPolicy) -> Self {
        Self {
            policy,
            redactor: None,
        }
    }

    /// Attaches a [`DiagnosticRedactor`] for safe server error diagnostics.
    #[must_use]
    pub const fn with_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }
}

impl<S> Layer<S> for ProblemPolicyLayer {
    type Service = ProblemPolicyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ProblemPolicyService {
            inner,
            policy: self.policy.clone(),
            redactor: self.redactor,
        }
    }
}

/// Service produced by [`ProblemPolicyLayer`].
#[derive(Debug, Clone)]
pub struct ProblemPolicyService<S> {
    inner: S,
    policy: ProblemPolicy,
    redactor: Option<DiagnosticRedactor>,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for ProblemPolicyService<S>
where
    S: Service<axum::http::Request<ReqBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.policy.clone());
        let policy = self.policy.clone();
        let redactor = self.redactor;
        let fut = self.inner.call(req);
        Box::pin(scope_problem_policy(policy, redactor, fut))
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn api_error_renders_explicit_and_fail_closed_5xx_with_observation_and_no_store() {
        let policy = ProblemPolicy::new("urn:acme:problem:")
            .with_legacy_error_mirror(true)
            .with_include_request_id(true)
            .with_fallback_5xx_title("Safe server error");
        let trace = TraceIds::new("corr-err-1").with_external_request_id("req-ext-1");

        let err = ApplicationError::internal("DB_CRASH", "postgres://secret@10.0.0.1")
            .with_detail("raw password=leaked");

        // Attempting to downgrade 5xx to 400 or inject a custom problem type must fail closed.
        let api_err = ApiError::new(err)
            .with_status(StatusCode::BAD_REQUEST)
            .with_problem_type("urn:secret:leak")
            .with_no_store();
        assert_eq!(api_err.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let resp = api_err.into_response_with(&policy, &trace);

        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            resp.headers().get("x-correlation-id"),
            Some(&HeaderValue::from_static("corr-err-1"))
        );

        let obs = resp
            .extensions()
            .get::<ProblemObservation>()
            .expect("ProblemObservation attached")
            .clone();
        assert_eq!(obs.status, 500);
        assert_eq!(obs.code, "INTERNAL_ERROR");
        assert_eq!(obs.title, "Safe server error");
        assert!(obs.is_server_error);
        assert!(!obs.is_corrupt_fact);
        let diag = obs.safe_diagnostic.expect("safe diagnostic");
        assert!(!diag.contains("secret"));
        assert!(!diag.contains("leaked"));

        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], 500);
        assert_eq!(json["code"], obs.code);
        assert_eq!(json["title"], obs.title);
        assert_eq!(json["type"], obs.problem_type);
        assert_eq!(json["code"], "INTERNAL_ERROR");
        assert_eq!(json["title"], "Safe server error");
        assert_eq!(json["type"], "urn:acme:problem:internal_error");
        assert_eq!(json["correlationId"], "corr-err-1");
        assert_eq!(json["requestId"], "req-ext-1");
        assert!(json.get("detail").is_none());
        assert_eq!(json["error"]["code"], "internal_error");
        assert_eq!(json["error"]["message"], "Safe server error");
    }

    #[tokio::test]
    async fn api_error_http_options_support_4xx_overrides_and_protect_corrupt_fact_and_5xx_promotion()
     {
        let policy = ProblemPolicy::new("urn:acme:problem:")
            .with_include_request_id(true)
            .with_fallback_5xx_title("Safe server error");

        // 1. Explicit 4xx status, problem type, and request ID override apply cleanly.
        let err_4xx = ApiError::new(
            ApplicationError::bad_request("CUSTOM_BAD", "Custom bad request")
                .with_detail("missing parameter"),
        )
        .with_status(StatusCode::UNPROCESSABLE_ENTITY)
        .with_problem_type("about:blank")
        .with_request_id("explicit-req-42");
        assert_eq!(err_4xx.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let resp_4xx = err_4xx.into_response_with(
            &policy,
            &TraceIds::new("corr-4xx").with_external_request_id("ext-ignored"),
        );
        assert_eq!(resp_4xx.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let obs_4xx = resp_4xx
            .extensions()
            .get::<ProblemObservation>()
            .expect("obs")
            .clone();
        assert!(!obs_4xx.is_server_error);
        let json_4xx: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_4xx.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json_4xx["status"], 422);
        assert_eq!(json_4xx["type"], "about:blank");
        assert_eq!(json_4xx["requestId"], "explicit-req-42");
        assert_eq!(json_4xx["detail"], "missing parameter");

        // 2. Request ID fallback populates requestId from correlationId when requested.
        let resp_fb = ApiError::new(ApplicationError::not_found("MISSING", "Not found"))
            .with_request_id_fallback(true)
            .into_response_with(&policy, &TraceIds::new("corr-fb"));
        let json_fb: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_fb.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json_fb["requestId"], "corr-fb");

        // 3. Promoting 408 timeout to 504 applies full fail-closed 5xx redaction.
        let resp_504 = ApiError::new(
            ApplicationError::timeout("REQUEST_TIMEOUT", "Request Timeout")
                .with_detail("internal backend waited 15s"),
        )
        .with_status(StatusCode::GATEWAY_TIMEOUT)
        .with_problem_type("urn:should:not:leak")
        .into_response_with(&policy, &TraceIds::new("corr-504"));
        assert_eq!(resp_504.status(), StatusCode::GATEWAY_TIMEOUT);
        let obs_504 = resp_504
            .extensions()
            .get::<ProblemObservation>()
            .expect("obs")
            .clone();
        assert!(obs_504.is_server_error);
        let json_504: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_504.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json_504["status"], 504);
        assert_eq!(json_504["code"], "INTERNAL_ERROR");
        assert_eq!(json_504["title"], "Safe server error");
        assert_eq!(json_504["type"], "urn:acme:problem:internal_error");
        assert!(json_504.get("detail").is_none());

        // 4. DataIntegrityError cannot be downgraded below 500 or leaked via custom type.
        let corrupt = ApiError::from(DataIntegrityError::new("orders", "total", "secret=-1"))
            .with_status(StatusCode::BAD_REQUEST)
            .with_problem_type("urn:leak:corrupt");
        assert_eq!(corrupt.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let resp_corrupt = corrupt.into_response_with(&policy, &TraceIds::new("corr-corrupt"));
        assert_eq!(resp_corrupt.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let obs_corrupt = resp_corrupt
            .extensions()
            .get::<ProblemObservation>()
            .expect("obs")
            .clone();
        assert!(obs_corrupt.is_server_error);
        assert!(obs_corrupt.is_corrupt_fact);
        let json_corrupt: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_corrupt.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(json_corrupt["status"], 500);
        assert_eq!(json_corrupt["code"], "corrupt_fact");
        assert_eq!(json_corrupt["type"], "urn:acme:problem:corrupt_fact");
        assert!(!json_corrupt.to_string().contains("secret=-1"));
    }
}
