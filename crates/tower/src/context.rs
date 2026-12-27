//! Per-request [`RequestContext`], correlation/request ID header parsing, and response-extension
//! diagnostic carriers ([`DiagnosticErrorExtension`], [`ProblemObservation`]).

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use svrkit_core::{
    ApplicationError, DiagnosticRedactor, EpochMs, ErrorKind, IdGenerator, SafeDiagnosticError,
};
use svrkit_http::{ProblemPolicy, ProblemRenderOptions, TraceIds, render_problem_with_options};
use uuid::Uuid;

/// Standard correlation identifier header name.
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
/// Standard external/request identifier header name.
pub const HEADER_REQUEST_ID: &str = "x-request-id";
/// Standard RFC 9457 Problem Details media type.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";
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

/// Renders an RFC 9457 Problem Details HTTP [`Response`] using any [`ProblemPolicy`] and
/// [`RequestContext`] already present in `extensions`, attaching [`DiagnosticErrorExtension`] so
/// an outer [`crate::RequestContextLayer`] can re-render and record [`ProblemObservation`].
pub(crate) fn render_problem_response<ResBody>(
    app_error: ApplicationError,
    extensions: &Extensions,
    no_store: bool,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> Response<ResBody>
where
    ResBody: From<Bytes>,
{
    let policy = extensions
        .get::<ProblemPolicy>()
        .cloned()
        .unwrap_or_default();
    let trace = extensions.get::<RequestContext>().map_or_else(
        || TraceIds::new(String::new()),
        RequestContext::to_trace_ids,
    );
    let options = ProblemRenderOptions::new();
    let doc = render_problem_with_options(&app_error, &trace, &policy, &options);
    let (status, body_bytes) = match serde_json::to_vec(&doc) {
        Ok(vec) => (doc.http_status(), Bytes::from(vec)),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Bytes::from_static(FALLBACK_PROBLEM_BODY),
        ),
    };

    let mut response = Response::new(ResBody::from(body_bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    if no_store {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    for (name, value) in extra_headers {
        response.headers_mut().insert(name.clone(), value.clone());
    }
    response
        .extensions_mut()
        .insert(DiagnosticErrorExtension::from_application_error(
            Arc::new(app_error),
            options,
        ));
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
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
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

/// Response extension attached by fail-safe error responders (such as `svrkit-axum`'s `ApiError`)
/// enabling outer [`crate::RequestContextService`] to log `5xx` diagnostics once with redaction
/// and re-render RFC 9457 Problem Details according to the configured [`ProblemPolicy`] and
/// request `correlation_id`.
#[derive(Clone)]
pub struct DiagnosticErrorExtension {
    application_error: Arc<ApplicationError>,
    diagnostic_error: Arc<dyn SafeDiagnosticError>,
    render_options: ProblemRenderOptions,
    explicit_request_id: Option<String>,
    explicit_policy: Option<ProblemPolicy>,
    explicit_trace_ids: Option<TraceIds>,
    explicit_redactor: Option<DiagnosticRedactor>,
}

impl fmt::Debug for DiagnosticErrorExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticErrorExtension")
            .field("kind", &self.application_error.kind())
            .field("is_corrupt_fact", &self.application_error.is_corrupt_fact())
            .field("has_explicit_policy", &self.explicit_policy.is_some())
            .field("has_explicit_trace_ids", &self.explicit_trace_ids.is_some())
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
        let cloned = Arc::clone(&application_error);
        let diagnostic_error: Arc<dyn SafeDiagnosticError> = cloned;
        Self {
            application_error,
            diagnostic_error,
            render_options,
            explicit_request_id: None,
            explicit_policy: None,
            explicit_trace_ids: None,
            explicit_redactor: None,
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

    #[must_use]
    pub fn application_error(&self) -> &ApplicationError {
        &self.application_error
    }

    #[must_use]
    pub fn diagnostic_error(&self) -> &Arc<dyn SafeDiagnosticError> {
        &self.diagnostic_error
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
