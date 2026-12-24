//! Unified RFC 9457 [`ApiError`] wrapping [`svrkit_core::ApplicationError`], task-local and
//! explicit [`ProblemPolicy`] / [`TraceIds`] rendering, and [`ProblemObservation`] metadata.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use svrkit_core::{
    ApplicationError, CorruptFact, DiagnosticRedactor, ErrorKind, IdFormatError,
    IdempotencyKeyError, ProblemPolicy, TraceIds, ValidationErrors, format_safe_diagnostic,
    render_problem,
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
    redactor: Option<DiagnosticRedactor>,
    no_store: bool,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Axum HTTP error responder wrapping [`svrkit_core::ApplicationError`] (orphan-rule local newtype).
///
/// Renders fail-closed RFC 9457 `application/problem+json` via [`svrkit_core::render_problem`],
/// resolving [`ProblemPolicy`] and [`TraceIds`] either from explicit builder overrides or from the
/// active request observation context, and attaches [`ProblemObservation`] to response extensions.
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

    /// Renders this error explicitly against `policy` and `trace_ids` without consulting
    /// task-local context.
    #[must_use]
    pub fn into_response_with(self, policy: &ProblemPolicy, trace_ids: &TraceIds) -> Response {
        let inner = *self.0;
        let doc = render_problem(&inner.error, trace_ids, policy);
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

        let redactor = inner.redactor.or_else(current_diagnostic_redactor);
        let safe_diagnostic = if inner.error.is_server_error() || inner.error.is_corrupt_fact() {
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
            is_server_error: inner.error.is_server_error(),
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

impl From<CorruptFact> for ApiError {
    fn from(fact: CorruptFact) -> Self {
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
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);
        Box::pin(scope_problem_policy(policy, redactor, async move {
            inner.call(req).await
        }))
    }
}

#[cfg(test)]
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
            .with_detail("raw password=leaked")
            .with_problem_type("urn:secret:leak");

        let resp = ApiError::new(err)
            .with_no_store()
            .into_response_with(&policy, &trace);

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
}
