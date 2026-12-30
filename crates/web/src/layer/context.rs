//! Per-request [`RequestContext`], correlation/request ID header parsing, and response-extension
//! diagnostic carriers ([`ProblemObservation`]).

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use crate::protocol::headers::single_header_value;
use crate::protocol::problem::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, PROBLEM_JSON_CONTENT_TYPE,
};
use crate::protocol::{
    ProblemDetails, ProblemPolicy, ProblemRenderOptions, TraceIds, render_problem_with_options,
};
use bytes::Bytes;
use http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use svrkit_core::{
    ApplicationError, DiagnosticRedactor, EpochMs, ErrorKind, IdGenerator, SafeDiagnosticError,
    format_safe_diagnostic,
};
use uuid::Uuid;

/// Maximum accepted byte length for incoming request or correlation IDs.
pub const MAX_CORRELATION_ID_LEN: usize = 128;
/// Constant low-cardinality route label assigned to unmatched (`404`) requests.
pub const UNMATCHED_ROUTE_LABEL: &str = "__unmatched__";
/// Standard liveness probe endpoint path.
pub const HEALTH_LIVE_PATH: &str = "/health/live";
/// Standard readiness probe endpoint path.
pub const HEALTH_READY_PATH: &str = "/health/ready";

const FALLBACK_PROBLEM_BODY: &[u8] =
    br#"{"status":500,"title":"Internal Server Error","detail":"failed to serialize problem response"}"#;

/// Serializes an RFC 9457 [`ProblemDetails`] document to `(StatusCode, Bytes)`, falling back to a
/// static `500 Internal Server Error` payload if JSON serialization fails.
#[must_use]
pub(crate) fn serialize_problem_bytes(doc: &ProblemDetails) -> (StatusCode, Bytes) {
    match serde_json::to_vec(doc) {
        Ok(vec) => (doc.http_status(), Bytes::from(vec)),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Bytes::from_static(FALLBACK_PROBLEM_BODY),
        ),
    }
}

/// Builds a [`ProblemObservation`] for `app_error` and its rendered `doc` using optional
/// `redactor`.
#[must_use]
pub(crate) fn build_problem_observation(
    app_error: &ApplicationError,
    doc: &ProblemDetails,
    redactor: Option<DiagnosticRedactor>,
) -> ProblemObservation {
    let is_server_error = doc.status >= 500 || app_error.is_internal();
    let is_corrupt_fact = app_error.is_corrupt_fact();
    let safe_diagnostic = if is_server_error || is_corrupt_fact {
        Some(format_safe_diagnostic(app_error, redactor))
    } else {
        app_error
            .diagnostic_source()
            .map(|src| format_safe_diagnostic(src, redactor))
    };

    ProblemObservation {
        status: doc.status,
        kind: app_error.kind(),
        code: doc.code.clone(),
        title: doc.title.clone(),
        problem_type: doc.problem_type.clone(),
        is_server_error,
        is_corrupt_fact,
        safe_diagnostic,
    }
}

/// Returns `true` when `path` is a standard `/health/live` or `/health/ready` probe path.
#[must_use]
pub fn is_health_probe_path(path: &str) -> bool {
    matches!(path, HEALTH_LIVE_PATH | HEALTH_READY_PATH)
}

/// Returns `true` when `(method, path)` is a standard `GET`/`HEAD` liveness or readiness probe.
#[must_use]
pub fn is_exempt_health_probe(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD) && is_health_probe_path(path)
}

/// Returns the function-pointer address of a [`DiagnosticRedactor`] for equality comparison of
/// cached render context without mutating `explicit_*` overrides.
#[must_use]
pub(crate) fn redactor_addr(redactor: Option<DiagnosticRedactor>) -> Option<usize> {
    redactor.map(|r| r.0 as usize)
}

/// Renders an RFC 9457 Problem Details HTTP [`Response`] using any [`ProblemPolicy`],
/// [`DiagnosticRedactor`], and [`RequestContext`] already present in `extensions`, attaching
/// [`ProblemObservation`], `Arc<dyn SafeDiagnosticError>`, and [`DiagnosticErrorExtension`] so
/// behavior is consistent with or without an outer [`crate::RequestContextLayer`].
pub(crate) fn render_problem_response<ResBody>(
    app_error: ApplicationError,
    extensions: &Extensions,
    no_store: bool,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> Response<ResBody>
where
    ResBody: From<Bytes>,
{
    let ext_policy = extensions.get::<ProblemPolicy>();
    let ext_ctx = extensions.get::<RequestContext>();
    let ext_redactor = extensions.get::<DiagnosticRedactor>().copied();

    let policy = ext_policy.cloned().unwrap_or_default();
    let trace = ext_ctx.map_or_else(
        || TraceIds::new(String::new()),
        RequestContext::to_trace_ids,
    );
    let options = ProblemRenderOptions::new();
    let doc = render_problem_with_options(&app_error, &trace, &policy, &options);
    let (status, body_bytes) = serialize_problem_bytes(&doc);

    let mut response = Response::new(ResBody::from(body_bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    if !doc.correlation_id.is_empty()
        && let Ok(val) = HeaderValue::from_str(&doc.correlation_id)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_CORRELATION_ID), val);
    }
    if no_store {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    for (name, value) in extra_headers {
        response.headers_mut().insert(name.clone(), value.clone());
    }

    let observation = build_problem_observation(&app_error, &doc, ext_redactor);
    let arc_err = Arc::new(app_error);
    let cloned_err = Arc::clone(&arc_err);
    let safe_diag_err: Arc<dyn SafeDiagnosticError> = cloned_err;
    let mut diag_ext = DiagnosticErrorExtension::from_application_error(arc_err, options);
    if ext_ctx.is_some() && ext_policy.is_some() {
        diag_ext = diag_ext.with_rendered_for_context(policy, trace, redactor_addr(ext_redactor));
    }

    let resp_exts = response.extensions_mut();
    resp_exts.insert(safe_diag_err);
    resp_exts.insert(diag_ext);
    resp_exts.insert(observation);
    response
}

/// Validates and trims an incoming request/correlation identifier.
///
/// Accepts non-empty strings up to [`MAX_CORRELATION_ID_LEN`] bytes containing only ASCII
/// alphanumeric characters or `-`, `_`, `.`, `:`.
#[must_use]
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CORRELATION_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extracts a single header `name` and sanitizes it with [`sanitize_request_id`].
///
/// Duplicate, non-UTF8, empty, overlong, or invalid-character headers return `None`.
#[must_use]
pub fn extract_sanitized_header(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let raw = single_header_value(headers, name).ok()??;
    sanitize_request_id(raw)
}

fn parse_canonical_uuid(raw: &str) -> Option<Uuid> {
    (raw.len() == uuid::fmt::Hyphenated::LENGTH)
        .then(|| Uuid::try_parse(raw).ok())
        .flatten()
}

/// Returns `true` if `raw` is a canonical 36-character `8-4-4-4-12` ASCII hexadecimal UUID.
#[must_use]
pub fn is_canonical_uuid(raw: &str) -> bool {
    parse_canonical_uuid(raw).is_some()
}

/// Strategy for resolving `correlation_id` and `request_id` from incoming request headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CorrelationIdStrategy {
    /// Prefers valid `x-correlation-id`, falls back to valid `x-request-id`, else generates UUIDv7.
    /// `request_id` uses valid `x-request-id` if present, else `correlation_id`.
    #[default]
    PreferCorrelationThenRequestId,
    /// Reads valid `x-request-id` as `external_request_id`; uses it lowercased as `correlation_id`
    /// only when [`is_canonical_uuid`] holds, else generates UUIDv7. `request_id` uses
    /// `external_request_id` if present, else `correlation_id`.
    CanonicalUuidOrGenerate,
}

impl CorrelationIdStrategy {
    /// Resolves a [`RequestContext`] from `headers`, `started_at`, and `id_generator`.
    #[must_use]
    pub fn resolve(
        self,
        headers: &HeaderMap,
        started_at: EpochMs,
        id_generator: &dyn IdGenerator,
    ) -> RequestContext {
        let req_header = HeaderName::from_static(HEADER_REQUEST_ID);
        let corr_header = HeaderName::from_static(HEADER_CORRELATION_ID);
        let external_request_id = extract_sanitized_header(headers, &req_header);

        let correlation_id = match self {
            Self::PreferCorrelationThenRequestId => extract_sanitized_header(headers, &corr_header)
                .or_else(|| external_request_id.clone())
                .unwrap_or_else(|| {
                    id_generator
                        .next_uuid_v7(started_at)
                        .hyphenated()
                        .to_string()
                }),
            Self::CanonicalUuidOrGenerate => external_request_id
                .as_deref()
                .and_then(parse_canonical_uuid)
                .map_or_else(
                    || {
                        id_generator
                            .next_uuid_v7(started_at)
                            .hyphenated()
                            .to_string()
                    },
                    |uuid| uuid.hyphenated().to_string(),
                ),
        };

        let request_id = external_request_id
            .clone()
            .unwrap_or_else(|| correlation_id.clone());

        RequestContext {
            correlation_id,
            request_id,
            external_request_id,
            started_at,
            extra: None,
        }
    }
}

/// Per-request correlation, timing, and extensible metadata stored in `http::Request::extensions()`.
#[derive(Clone)]
pub struct RequestContext {
    correlation_id: String,
    request_id: String,
    external_request_id: Option<String>,
    started_at: EpochMs,
    extra: Option<Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for RequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContext")
            .field("correlation_id", &self.correlation_id)
            .field("request_id", &self.request_id)
            .field("external_request_id", &self.external_request_id)
            .field("started_at", &self.started_at)
            .field("has_extra", &self.extra.is_some())
            .finish()
    }
}

impl RequestContext {
    /// Constructs a [`RequestContext`] explicitly (primarily for tests or custom adapters).
    #[must_use]
    pub fn new(
        correlation_id: impl Into<String>,
        request_id: impl Into<String>,
        started_at: EpochMs,
    ) -> Self {
        Self {
            correlation_id: correlation_id.into(),
            request_id: request_id.into(),
            external_request_id: None,
            started_at,
            extra: None,
        }
    }

    /// Sets the optional external `x-request-id` header value.
    #[must_use]
    pub fn with_external_request_id(mut self, external_request_id: impl Into<String>) -> Self {
        self.external_request_id = Some(external_request_id.into());
        self
    }

    /// Returns the resolved correlation identifier.
    #[must_use]
    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    /// Returns the resolved request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the sanitized incoming `x-request-id` header value, if one was supplied.
    #[must_use]
    pub fn external_request_id(&self) -> Option<&str> {
        self.external_request_id.as_deref()
    }

    /// Returns the typed UTC timestamp captured when the request entered middleware.
    #[must_use]
    pub const fn started_at(&self) -> EpochMs {
        self.started_at
    }

    /// Returns the raw UNIX epoch millisecond timestamp captured when the request entered.
    #[must_use]
    pub const fn started_at_ms(&self) -> i64 {
        self.started_at.as_millis()
    }

    /// Projects this context into [`TraceIds`] for RFC 9457 Problem Details rendering.
    #[must_use]
    pub fn to_trace_ids(&self) -> TraceIds {
        let mut trace = TraceIds::new(self.correlation_id.clone());
        if let Some(ext) = &self.external_request_id {
            trace = trace.with_external_request_id(ext.clone());
        }
        trace
    }

    /// Attaches a typed metadata payload to this context, replacing any previous extra value.
    #[must_use]
    pub fn with_extra<T: Send + Sync + 'static>(mut self, val: T) -> Self {
        self.set_extra(val);
        self
    }

    /// Sets or replaces the typed metadata payload in place.
    pub fn set_extra<T: Send + Sync + 'static>(&mut self, val: T) {
        self.extra = Some(Arc::new(val));
    }

    /// Retrieves a reference to the typed metadata payload if present and matching `T`.
    #[must_use]
    pub fn extra<T: 'static>(&self) -> Option<&T> {
        self.extra
            .as_deref()
            .and_then(|val| val.downcast_ref::<T>())
    }
}

/// Structured, fail-closed error observation attached to HTTP response extensions.
///
/// Allows completion hooks and telemetry layers to inspect error classification and redacted
/// diagnostics without reparsing response JSON bodies.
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

/// Response extension attached by fail-safe error responders (such as `response::ApiError`)
/// enabling outer [`crate::RequestContextService`] to log `5xx` diagnostics once with redaction
/// and re-render RFC 9457 Problem Details according to the configured [`ProblemPolicy`] and
/// request `correlation_id`.
#[derive(Clone)]
pub(crate) struct DiagnosticErrorExtension {
    application_error: Arc<ApplicationError>,
    render_options: ProblemRenderOptions,
    explicit_request_id: Option<String>,
    explicit_policy: Option<ProblemPolicy>,
    explicit_trace_ids: Option<TraceIds>,
    explicit_redactor: Option<DiagnosticRedactor>,
    rendered_policy: Option<ProblemPolicy>,
    rendered_trace: Option<TraceIds>,
    rendered_redactor_addr: Option<usize>,
    logged_server_error: bool,
}

impl fmt::Debug for DiagnosticErrorExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticErrorExtension")
            .field("kind", &self.application_error.kind())
            .field("is_corrupt_fact", &self.application_error.is_corrupt_fact())
            .field("has_explicit_policy", &self.explicit_policy.is_some())
            .field("has_explicit_trace_ids", &self.explicit_trace_ids.is_some())
            .field("already_rendered", &self.rendered_policy.is_some())
            .field("logged_server_error", &self.logged_server_error)
            .finish()
    }
}

impl DiagnosticErrorExtension {
    /// Constructs a [`DiagnosticErrorExtension`] from an `Arc<ApplicationError>`.
    #[must_use]
    pub fn from_application_error(
        application_error: Arc<ApplicationError>,
        render_options: ProblemRenderOptions,
    ) -> Self {
        Self {
            application_error,
            render_options,
            explicit_request_id: None,
            explicit_policy: None,
            explicit_trace_ids: None,
            explicit_redactor: None,
            rendered_policy: None,
            rendered_trace: None,
            rendered_redactor_addr: None,
            logged_server_error: false,
        }
    }

    #[must_use]
    pub fn with_explicit_request_id(mut self, request_id: Option<String>) -> Self {
        self.explicit_request_id = request_id;
        self
    }

    #[must_use]
    pub fn with_explicit_policy(mut self, policy: Option<ProblemPolicy>) -> Self {
        self.explicit_policy = policy;
        self
    }

    #[must_use]
    pub fn with_explicit_trace_ids(mut self, trace_ids: Option<TraceIds>) -> Self {
        self.explicit_trace_ids = trace_ids;
        self
    }

    #[must_use]
    pub const fn with_explicit_redactor(mut self, redactor: Option<DiagnosticRedactor>) -> Self {
        self.explicit_redactor = redactor;
        self
    }

    /// Marks that the response body and [`ProblemObservation`] were already rendered using
    /// `(policy, trace, redactor_addr)` so an outer [`crate::RequestContextLayer`] matching the
    /// same tuple can skip redundant JSON re-serialization and observation rebuilds.
    #[must_use]
    pub fn with_rendered_for_context(
        mut self,
        policy: ProblemPolicy,
        trace: TraceIds,
        redactor_addr: Option<usize>,
    ) -> Self {
        self.rendered_policy = Some(policy);
        self.rendered_trace = Some(trace);
        self.rendered_redactor_addr = redactor_addr;
        self
    }

    /// Returns `true` when the response body was already serialized for `(policy, trace)`.
    #[must_use]
    pub fn is_body_rendered_for(&self, policy: &ProblemPolicy, trace: &TraceIds) -> bool {
        self.rendered_policy.as_ref() == Some(policy) && self.rendered_trace.as_ref() == Some(trace)
    }

    /// Returns `true` when both the response body and [`ProblemObservation`] were already rendered
    /// for `(policy, trace, redactor_addr)`.
    #[must_use]
    pub fn is_fully_rendered_for(
        &self,
        policy: &ProblemPolicy,
        trace: &TraceIds,
        redactor_addr: Option<usize>,
    ) -> bool {
        self.is_body_rendered_for(policy, trace) && self.rendered_redactor_addr == redactor_addr
    }

    /// Returns `true` if an inner [`crate::RequestContextLayer`] / `ProblemPolicyLayer` has
    /// already emitted the single `5xx` diagnostic error log for this response.
    #[must_use]
    pub const fn is_server_error_logged(&self) -> bool {
        self.logged_server_error
    }

    /// Marks that the `5xx` diagnostic error log has been emitted (preventing duplicate logs when
    /// multiple `ProblemPolicyLayer` / `RequestContextLayer` layers are stacked).
    pub const fn mark_server_error_logged(&mut self) {
        self.logged_server_error = true;
    }

    #[must_use]
    pub fn application_error(&self) -> &ApplicationError {
        &self.application_error
    }

    #[must_use]
    pub const fn render_options(&self) -> &ProblemRenderOptions {
        &self.render_options
    }

    #[must_use]
    pub fn explicit_request_id(&self) -> Option<&str> {
        self.explicit_request_id.as_deref()
    }

    #[must_use]
    pub const fn explicit_policy(&self) -> Option<&ProblemPolicy> {
        self.explicit_policy.as_ref()
    }

    #[must_use]
    pub const fn explicit_trace_ids(&self) -> Option<&TraceIds> {
        self.explicit_trace_ids.as_ref()
    }

    #[must_use]
    pub const fn explicit_redactor(&self) -> Option<DiagnosticRedactor> {
        self.explicit_redactor
    }
}

/// Marker inserted into response extensions once an inner `RequestContextLayer` /
/// `ProblemPolicyLayer` has emitted the single `5xx` diagnostic log for a non-`ApiError`
/// `Arc<dyn SafeDiagnosticError>` response.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServerErrorLogged;
