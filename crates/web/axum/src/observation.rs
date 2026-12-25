//! Correlation ID generation (RFC 9562 UUIDv7 via `uuid`), HTTP route inspection,
//! `tokio::task_local!` request observation context, and drop-safe completion hooks.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use svrkit_core::DiagnosticRedactor;
use svrkit_http::ProblemPolicy;
use svrkit_runtime::clock::EpochClock;
use tracing::Instrument as _;
use uuid::{Timestamp, Uuid};

use crate::headers::single_header;
use crate::response::scope_problem_policy;

/// Standard request identifier HTTP header name (`x-request-id`).
pub const HEADER_REQUEST_ID: &str = "x-request-id";
/// Standard correlation identifier HTTP header name (`x-correlation-id`).
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
/// Maximum accepted byte length for incoming request or correlation IDs.
pub const MAX_CORRELATION_ID_LEN: usize = 128;

static UUID_V7_COUNTER: AtomicU64 = AtomicU64::new(0);

fn generate_uuid_v7(now_ms: i64) -> Uuid {
    let ts_ms = u64::try_from(now_ms).unwrap_or(0);
    let secs = ts_ms / 1_000;
    let subsec_nanos = u32::try_from((ts_ms % 1_000) * 1_000_000).unwrap_or(0);
    let seq = u128::from(UUID_V7_COUNTER.fetch_add(1, Ordering::Relaxed) & 0x0fff);
    Uuid::new_v7(Timestamp::from_unix_time(secs, subsec_nanos, seq, 12))
}

/// Generates a 16-byte RFC 9562 UUIDv7 using `now_ms` (48-bit big-endian UNIX milliseconds),
/// a 12-bit monotonic counter in `rand_a`, and OS CSPRNG entropy in `rand_b`.
#[must_use]
pub fn generate_uuid_v7_bytes(now_ms: i64) -> [u8; 16] {
    *generate_uuid_v7(now_ms).as_bytes()
}

/// Formats an RFC 9562 UUIDv7 correlation ID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
#[must_use]
pub fn generate_correlation_id(now_ms: i64) -> String {
    generate_uuid_v7(now_ms).hyphenated().to_string()
}

/// Returns the matched Axum route template (e.g. `/users/{id}`), falling back to the raw URI path.
#[must_use]
pub fn route_template(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or_else(|| parts.uri.path())
}

/// Returns the request target `path?query` (or `path` if no query is present).
#[must_use]
pub fn target_uri(parts: &Parts) -> &str {
    parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |pq| pq.as_str())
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
    let raw = single_header(headers, name).ok()??;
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

/// Per-request observation metadata stored in request extensions and [`CURRENT_OBSERVED_CONTEXT`].
#[derive(Clone)]
pub struct ObservedContext {
    pub request_id: String,
    pub correlation_id: String,
    pub external_request_id: Option<String>,
    pub started_at_ms: i64,
    extra: Option<Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for ObservedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedContext")
            .field("request_id", &self.request_id)
            .field("correlation_id", &self.correlation_id)
            .field("external_request_id", &self.external_request_id)
            .field("started_at_ms", &self.started_at_ms)
            .field("has_extra", &self.extra.is_some())
            .finish()
    }
}

impl ObservedContext {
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

tokio::task_local! {
    /// Task-local active [`ObservedContext`] scoped by [`with_observation`] and
    /// [`scope_observed_context`].
    pub static CURRENT_OBSERVED_CONTEXT: ObservedContext;
}

/// Returns a clone of the active task-local [`ObservedContext`], if inside an observed request.
#[must_use]
pub fn current_observed_context() -> Option<ObservedContext> {
    CURRENT_OBSERVED_CONTEXT.try_with(Clone::clone).ok()
}

/// Returns the active task-local correlation ID, if inside an observed request.
#[must_use]
pub fn current_correlation_id() -> Option<String> {
    CURRENT_OBSERVED_CONTEXT
        .try_with(|ctx| ctx.correlation_id.clone())
        .ok()
}

/// Returns the active task-local request ID, if inside an observed request.
#[must_use]
pub fn current_request_id() -> Option<String> {
    CURRENT_OBSERVED_CONTEXT
        .try_with(|ctx| ctx.request_id.clone())
        .ok()
}

/// Wraps `fut` so it inherits both the current [`CURRENT_OBSERVED_CONTEXT`] (if active) and the
/// current [`tracing::Span`].
pub fn scope_observed_context<F: Future>(fut: F) -> impl Future<Output = F::Output> {
    let ctx = current_observed_context();
    let span = tracing::Span::current();
    async move {
        match ctx {
            Some(ctx) => CURRENT_OBSERVED_CONTEXT.scope(ctx, fut).await,
            None => fut.await,
        }
    }
    .instrument(span)
}

/// Spawns `fut` onto Tokio while propagating the active [`CURRENT_OBSERVED_CONTEXT`] and
/// [`tracing::Span`].
pub fn spawn_with_observed_context<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_observed_context(fut))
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
    RequestIdUuidOrV7,
}

impl CorrelationIdStrategy {
    fn resolve(self, headers: &HeaderMap, started_at_ms: i64) -> ObservedContext {
        let req_header = HeaderName::from_static(HEADER_REQUEST_ID);
        let corr_header = HeaderName::from_static(HEADER_CORRELATION_ID);
        let external_request_id = extract_sanitized_header(headers, &req_header);

        let correlation_id = match self {
            Self::PreferCorrelationThenRequestId => extract_sanitized_header(headers, &corr_header)
                .or_else(|| external_request_id.clone())
                .unwrap_or_else(|| generate_correlation_id(started_at_ms)),
            Self::RequestIdUuidOrV7 => external_request_id
                .as_deref()
                .and_then(parse_canonical_uuid)
                .map_or_else(
                    || generate_correlation_id(started_at_ms),
                    |uuid| uuid.hyphenated().to_string(),
                ),
        };

        let request_id = external_request_id
            .clone()
            .unwrap_or_else(|| correlation_id.clone());

        ObservedContext {
            request_id,
            correlation_id,
            external_request_id,
            started_at_ms,
            extra: None,
        }
    }
}

/// Terminal outcome of an observed HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// Response headers were produced normally by the inner service.
    Headers,
    /// Request future was cancelled or dropped before a response was produced.
    Dropped,
}

/// Zero-allocation-when-unused per-request slot allowing [`ObservationHook::on_response`] to
/// attach typed response metadata forwarded to [`ObservationHook::on_finish`] via
/// [`RequestCompletion::response_meta`].
#[derive(Default)]
pub struct ResponseMetaSlot(Option<Box<dyn Any + Send + Sync>>);

impl fmt::Debug for ResponseMetaSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseMetaSlot")
            .field("has_meta", &self.0.is_some())
            .finish()
    }
}

impl ResponseMetaSlot {
    /// Stores typed response metadata for retrieval in [`ObservationHook::on_finish`].
    pub fn set<T: Send + Sync + 'static>(&mut self, val: T) {
        self.0 = Some(Box::new(val));
    }

    /// Retrieves a reference to the stored typed metadata if present and matching `T`.
    #[must_use]
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.0.as_deref().and_then(|val| val.downcast_ref::<T>())
    }
}

/// Telemetry summary passed to [`ObservationHook::on_finish`] when a request completes or drops.
#[derive(Clone, Copy)]
pub struct RequestCompletion<'a> {
    pub route: &'a str,
    pub method: &'static str,
    pub status: Option<u16>,
    pub outcome: RequestOutcome,
    pub duration_ms: u64,
    pub correlation_id: &'a str,
    pub request_id: &'a str,
    pub response_meta: Option<&'a (dyn Any + Send + Sync)>,
}

impl fmt::Debug for RequestCompletion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestCompletion")
            .field("route", &self.route)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("outcome", &self.outcome)
            .field("duration_ms", &self.duration_ms)
            .field("correlation_id", &self.correlation_id)
            .field("request_id", &self.request_id)
            .field("has_response_meta", &self.response_meta.is_some())
            .finish()
    }
}

impl RequestCompletion<'_> {
    /// Retrieves typed response metadata attached via [`ResponseMetaSlot::set`] during
    /// [`ObservationHook::on_response`], if present and matching `T`.
    #[must_use]
    pub fn response_meta<T: 'static>(&self) -> Option<&T> {
        self.response_meta.and_then(|val| val.downcast_ref::<T>())
    }
}

/// Pluggable lifecycle hook for response inspection and drop-safe request completion telemetry.
pub trait ObservationHook: Send + Sync + 'static {
    /// Invoked immediately after the inner service produces `response`, before correlation headers
    /// are echoed. Consumers may attach typed metadata via `meta.set(...)` for [`Self::on_finish`].
    fn on_response(
        &self,
        _ctx: &ObservedContext,
        _response: &mut Response,
        _meta: &mut ResponseMetaSlot,
    ) {
    }

    /// Invoked from a `Drop` guard when the request completes normally or is cancelled/dropped.
    fn on_finish(&self, _completion: &RequestCompletion<'_>) {}
}

type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;
type ContextEnricher = Arc<dyn Fn(&Parts, &mut ObservedContext) + Send + Sync>;

/// Configuration builder for [`with_observation`].
#[derive(Clone)]
pub struct ObservationConfig {
    clock: ClockFn,
    strategy: CorrelationIdStrategy,
    http_trace: bool,
    hook: Option<Arc<dyn ObservationHook>>,
    context_enricher: Option<ContextEnricher>,
    problem_policy: Option<ProblemPolicy>,
    diagnostic_redactor: Option<DiagnosticRedactor>,
}

impl Default for ObservationConfig {
    fn default() -> Self {
        let clock = EpochClock::system();
        Self {
            clock: Arc::new(move || clock.now_millis()),
            strategy: CorrelationIdStrategy::default(),
            http_trace: false,
            hook: None,
            context_enricher: None,
            problem_policy: None,
            diagnostic_redactor: None,
        }
    }
}

impl fmt::Debug for ObservationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservationConfig")
            .field("strategy", &self.strategy)
            .field("http_trace", &self.http_trace)
            .field("has_hook", &self.hook.is_some())
            .field("has_context_enricher", &self.context_enricher.is_some())
            .field("has_problem_policy", &self.problem_policy.is_some())
            .field(
                "has_diagnostic_redactor",
                &self.diagnostic_redactor.is_some(),
            )
            .finish()
    }
}

impl ObservationConfig {
    /// Creates an [`ObservationConfig`] with system clock, default strategy, and no hook.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the wall-clock source using an [`EpochClock`].
    #[must_use]
    pub fn with_clock(self, clock: EpochClock) -> Self {
        self.with_clock_fn(Arc::new(move || clock.now_millis()))
    }

    /// Overrides the wall-clock source using a custom millisecond timestamp closure.
    #[must_use]
    pub fn with_clock_fn(mut self, clock_fn: ClockFn) -> Self {
        self.clock = clock_fn;
        self
    }

    /// Configures the [`CorrelationIdStrategy`].
    #[must_use]
    pub const fn with_strategy(mut self, strategy: CorrelationIdStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Enables or disables emitting a single structured `http.request` span (`INFO` level).
    #[must_use]
    pub const fn with_http_trace(mut self, enabled: bool) -> Self {
        self.http_trace = enabled;
        self
    }

    /// Installs an [`ObservationHook`] for response inspection and drop-safe completion telemetry.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn ObservationHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Registers a callback invoked on request entry to enrich [`ObservedContext`] (e.g., attaching
    /// typed `extra` metadata).
    #[must_use]
    pub fn with_context_enricher<F>(mut self, enricher: F) -> Self
    where
        F: Fn(&Parts, &mut ObservedContext) + Send + Sync + 'static,
    {
        self.context_enricher = Some(Arc::new(enricher));
        self
    }

    /// Configures the [`ProblemPolicy`] injected into request extensions and task-local storage
    /// for [`crate::response::ApiError`] rendering.
    #[must_use]
    pub fn with_problem_policy(mut self, policy: ProblemPolicy) -> Self {
        self.problem_policy = Some(policy);
        self
    }

    /// Configures an optional [`DiagnosticRedactor`] scoped alongside [`ProblemPolicy`].
    #[must_use]
    pub const fn with_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self
    }
}

struct CompletionGuard {
    route: String,
    method: &'static str,
    started: Instant,
    correlation_id: String,
    request_id: String,
    status: Option<u16>,
    outcome: RequestOutcome,
    response_meta: Option<Box<dyn Any + Send + Sync>>,
    hook: Option<Arc<dyn ObservationHook>>,
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if let Some(hook) = &self.hook {
            let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            hook.on_finish(&RequestCompletion {
                route: &self.route,
                method: self.method,
                status: self.status,
                outcome: self.outcome,
                duration_ms,
                correlation_id: &self.correlation_id,
                request_id: &self.request_id,
                response_meta: self.response_meta.as_deref(),
            });
        }
    }
}

fn static_method_str(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::CONNECT => "CONNECT",
        Method::PATCH => "PATCH",
        Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

async fn observe_request(config: ObservationConfig, req: Request, next: Next) -> Response {
    let started = Instant::now();
    let started_at_ms = (config.clock)();

    let (mut parts, body) = req.into_parts();
    let mut ctx = config.strategy.resolve(&parts.headers, started_at_ms);
    if let Some(enricher) = &config.context_enricher {
        enricher(&parts, &mut ctx);
    }

    let route = route_template(&parts).to_owned();
    let method = static_method_str(&parts.method);
    let policy = config.problem_policy.clone().unwrap_or_default();
    parts.extensions.insert(ctx.clone());
    parts.extensions.insert(policy.clone());
    let req = Request::from_parts(parts, body);

    let mut guard = CompletionGuard {
        route: route.clone(),
        method,
        started,
        correlation_id: ctx.correlation_id.clone(),
        request_id: ctx.request_id.clone(),
        status: None,
        outcome: RequestOutcome::Dropped,
        response_meta: None,
        hook: config.hook.clone(),
    };

    let run_inner = CURRENT_OBSERVED_CONTEXT.scope(
        ctx.clone(),
        scope_problem_policy(policy, config.diagnostic_redactor, async move {
            next.run(req).await
        }),
    );

    let mut response = if config.http_trace {
        let span = tracing::info_span!(
            "http.request",
            method = %method,
            route = %route,
            request_id = %ctx.request_id,
            correlation_id = %ctx.correlation_id,
        );
        run_inner.instrument(span).await
    } else {
        run_inner.await
    };

    if let Some(hook) = &config.hook {
        let mut meta = ResponseMetaSlot::default();
        hook.on_response(&ctx, &mut response, &mut meta);
        guard.response_meta = meta.0;
    }

    if let Ok(val) = HeaderValue::from_str(&ctx.correlation_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_CORRELATION_ID), val);
    }
    if let Ok(val) = HeaderValue::from_str(&ctx.request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_REQUEST_ID), val);
    }

    guard.status = Some(response.status().as_u16());
    guard.outcome = RequestOutcome::Headers;

    response
}

/// Wraps `router` with a single `http.request` tracing span when standalone [`crate::stack::HttpDefaults`]
/// tracing is enabled without [`with_observation`].
pub(crate) fn with_single_http_trace<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(
        async move |req: Request, next: Next| {
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str)
                .unwrap_or_else(|| req.uri().path())
                .to_owned();
            let method = static_method_str(req.method());
            let (request_id, correlation_id) = req
                .extensions()
                .get::<ObservedContext>()
                .map_or((String::new(), String::new()), |ctx| {
                    (ctx.request_id.clone(), ctx.correlation_id.clone())
                });
            let span = tracing::info_span!(
                "http.request",
                method = %method,
                route = %route,
                request_id = %request_id,
                correlation_id = %correlation_id,
            );
            next.run(req).instrument(span).await
        },
    ))
}

/// Wraps `router` with request observation middleware: resolves [`ObservedContext`], inserts it
/// into request extensions, scopes [`CURRENT_OBSERVED_CONTEXT`] and
/// [`crate::response::CURRENT_PROBLEM_POLICY`], optionally creates a single `INFO` `http.request`
/// span, echoes `x-correlation-id` and `x-request-id` on responses, and invokes
/// [`ObservationHook`] on response and drop-safe completion.
pub fn with_observation<S>(router: Router<S>, config: ObservationConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let cfg = config.clone();
        async move { observe_request(cfg, req, next).await }
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tower::ServiceExt as _;

    use super::*;

    #[test]
    fn uuid_v7_encodes_timestamp_version_variant_and_uniqueness() {
        let ts_ms = 1_709_251_199_123_i64;
        let b1 = generate_uuid_v7_bytes(ts_ms);
        let b2 = generate_uuid_v7_bytes(ts_ms);

        assert_ne!(b1, b2);
        let mut ts_buf = [0_u8; 8];
        ts_buf[2..8].copy_from_slice(&b1[0..6]);
        assert_eq!(u64::from_be_bytes(ts_buf), ts_ms as u64);
        assert_eq!(b1[6] >> 4, 0x07);
        assert_eq!(b1[8] >> 6, 0b10);

        let parsed_b1 = Uuid::from_bytes(b1);
        assert_eq!(parsed_b1.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_b1.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(
            parsed_b1.get_timestamp().expect("v7 timestamp").to_unix(),
            (1_709_251_199, 123_000_000)
        );

        let id = generate_correlation_id(ts_ms);
        assert_eq!(id.len(), 36);
        assert!(is_canonical_uuid(&id));
        assert_eq!(&id[14..15], "7");
        let variant_nibble = u8::from_str_radix(&id[19..20], 16).expect("valid hex nibble");
        assert!((0x8..=0xb).contains(&variant_nibble));
        let parsed_id = Uuid::try_parse(&id).expect("valid uuid");
        assert_eq!(parsed_id.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_id.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(
            parsed_id.get_timestamp().expect("v7 timestamp").to_unix(),
            (1_709_251_199, 123_000_000)
        );

        // Explicit now_ms is never clamped by prior future timestamps, and negative values clamp to 0.
        let future = Uuid::from_bytes(generate_uuid_v7_bytes(2_000_000_000_999));
        let earlier = Uuid::from_bytes(generate_uuid_v7_bytes(1_700_000_000_042));
        let negative = Uuid::from_bytes(generate_uuid_v7_bytes(-500));
        assert_eq!(
            future.get_timestamp().expect("future ts").to_unix(),
            (2_000_000_000, 999_000_000)
        );
        assert_eq!(
            earlier.get_timestamp().expect("earlier ts").to_unix(),
            (1_700_000_000, 42_000_000)
        );
        assert_eq!(
            negative.get_timestamp().expect("clamped ts").to_unix(),
            (0, 0)
        );

        // High-volume same-millisecond uniqueness (including across 12-bit counter wraparound).
        let mut seen = std::collections::HashSet::with_capacity(5_000);
        for _ in 0..5_000 {
            let generated = generate_correlation_id(ts_ms);
            assert!(is_canonical_uuid(&generated));
            assert!(seen.insert(generated));
        }
    }

    #[test]
    fn route_template_and_target_uri_extract_paths_and_queries() {
        let req = Request::builder()
            .uri("/v1/items/42?expand=true")
            .body(Body::empty())
            .expect("valid request");
        let (parts, _body) = req.into_parts();
        assert_eq!(route_template(&parts), "/v1/items/42");
        assert_eq!(target_uri(&parts), "/v1/items/42?expand=true");
    }

    #[test]
    fn sanitizers_and_uuid_validation_enforce_strict_rules() {
        assert_eq!(
            sanitize_request_id("  req-1_a.b:2  "),
            Some("req-1_a.b:2".to_owned())
        );
        assert_eq!(sanitize_request_id(""), None);
        assert_eq!(sanitize_request_id("   "), None);
        assert_eq!(sanitize_request_id("has space"), None);
        assert_eq!(sanitize_request_id("bad/slash"), None);
        assert_eq!(
            sanitize_request_id(&"a".repeat(MAX_CORRELATION_ID_LEN)),
            Some("a".repeat(MAX_CORRELATION_ID_LEN))
        );
        assert_eq!(
            sanitize_request_id(&"a".repeat(MAX_CORRELATION_ID_LEN + 1)),
            None
        );

        assert!(is_canonical_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_canonical_uuid("550E8400-E29B-41D4-A716-446655440000"));
        assert!(!is_canonical_uuid("550e8400-e29b-41d4-a716-44665544000"));
        assert!(!is_canonical_uuid("550e8400_e29b_41d4_a716_446655440000"));
        assert!(!is_canonical_uuid("550e8400-e29b-41d4-a716-44665544000g"));
        // Reject non-canonical UUID encodings accepted by general parsers (simple, braced, URN).
        assert!(!is_canonical_uuid("550e8400e29b41d4a716446655440000"));
        assert!(!is_canonical_uuid("{550e8400-e29b-41d4-a716-446655440000}"));
        assert!(!is_canonical_uuid(
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000"
        ));

        let mut headers = HeaderMap::new();
        let name = HeaderName::from_static(HEADER_REQUEST_ID);
        headers.insert(name.clone(), HeaderValue::from_static("ok-123"));
        assert_eq!(
            extract_sanitized_header(&headers, &name),
            Some("ok-123".to_owned())
        );
        headers.append(name.clone(), HeaderValue::from_static("dup-456"));
        assert_eq!(extract_sanitized_header(&headers, &name), None);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ResponseTag {
        status_class: &'static str,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedCompletion {
        route: String,
        method: &'static str,
        status: Option<u16>,
        outcome: RequestOutcome,
        correlation_id: String,
        request_id: String,
        response_tag: Option<ResponseTag>,
    }

    #[derive(Default)]
    struct TestHook {
        responses: Mutex<Vec<u16>>,
        completions: Mutex<Vec<RecordedCompletion>>,
    }

    impl ObservationHook for TestHook {
        fn on_response(
            &self,
            _ctx: &ObservedContext,
            response: &mut Response,
            meta: &mut ResponseMetaSlot,
        ) {
            let status = response.status().as_u16();
            if let Ok(mut guard) = self.responses.lock() {
                guard.push(status);
            }
            meta.set(ResponseTag {
                status_class: if status < 400 { "ok" } else { "err" },
            });
            response.headers_mut().insert(
                HeaderName::from_static("x-hook-seen"),
                HeaderValue::from_static("1"),
            );
        }

        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.completions.lock() {
                guard.push(RecordedCompletion {
                    route: completion.route.to_owned(),
                    method: completion.method,
                    status: completion.status,
                    outcome: completion.outcome,
                    correlation_id: completion.correlation_id.to_owned(),
                    request_id: completion.request_id.to_owned(),
                    response_tag: completion.response_meta::<ResponseTag>().cloned(),
                });
            }
        }
    }

    #[tokio::test]
    async fn observation_middleware_populates_context_task_local_extra_and_hooks() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct TenantTag(String);

        let clock = EpochClock::fixed_millis(1_760_000_000_500);
        let hook = Arc::new(TestHook::default());

        let router = Router::new().route(
            "/v1/items/{id}",
            get(|Extension(ctx): Extension<ObservedContext>| async move {
                let tl_corr = current_correlation_id().expect("task_local correlation_id");
                let tl_req = current_request_id().expect("task_local request_id");
                let tl_ctx = current_observed_context().expect("task_local context");
                assert_eq!(tl_corr, ctx.correlation_id);
                assert_eq!(tl_req, ctx.request_id);
                assert_eq!(tl_ctx.started_at_ms, 1_760_000_000_500);

                let spawned_corr = spawn_with_observed_context(async {
                    current_correlation_id().expect("propagated correlation_id")
                })
                .await
                .expect("spawned task succeeded");
                assert_eq!(spawned_corr, ctx.correlation_id);

                let tenant = ctx
                    .extra::<TenantTag>()
                    .map(|t| t.0.clone())
                    .unwrap_or_default();
                format!("{tenant}|{}", ctx.correlation_id)
            }),
        );

        let config = ObservationConfig::new()
            .with_clock(clock)
            .with_strategy(CorrelationIdStrategy::PreferCorrelationThenRequestId)
            .with_http_trace(true)
            .with_hook(Arc::clone(&hook) as Arc<dyn ObservationHook>)
            .with_context_enricher(|parts, ctx| {
                let tenant = parts
                    .headers
                    .get("x-tenant")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("default")
                    .to_owned();
                ctx.set_extra(TenantTag(tenant));
            });

        let app = with_observation(router, config);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/items/42")
                    .header(HEADER_CORRELATION_ID, "corr-abc")
                    .header(HEADER_REQUEST_ID, "req-xyz")
                    .header("x-tenant", "acme")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot succeeded");

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static("corr-abc"))
        );
        assert_eq!(
            resp.headers().get(HEADER_REQUEST_ID),
            Some(&HeaderValue::from_static("req-xyz"))
        );
        assert_eq!(
            resp.headers().get("x-hook-seen"),
            Some(&HeaderValue::from_static("1"))
        );

        let body = axum::body::to_bytes(resp.into_body(), 256)
            .await
            .expect("body read");
        assert_eq!(&body[..], b"acme|corr-abc");

        let completions = hook.completions.lock().expect("lock completions");
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].route, "/v1/items/{id}");
        assert_eq!(completions[0].method, "GET");
        assert_eq!(completions[0].status, Some(200));
        assert_eq!(completions[0].outcome, RequestOutcome::Headers);
        assert_eq!(completions[0].correlation_id, "corr-abc");
        assert_eq!(completions[0].request_id, "req-xyz");
        assert_eq!(
            completions[0].response_tag,
            Some(ResponseTag { status_class: "ok" })
        );
    }

    #[tokio::test]
    async fn observation_strategy_request_id_uuid_or_v7_behaves_correctly() {
        let clock = EpochClock::fixed_millis(1_760_000_001_000);
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let app = with_observation(
            router,
            ObservationConfig::new()
                .with_clock(clock)
                .with_strategy(CorrelationIdStrategy::RequestIdUuidOrV7),
        );

        // Canonical uppercase UUID -> lowercased correlation_id, preserves external request_id
        let resp_uuid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(HEADER_REQUEST_ID, "550E8400-E29B-41D4-A716-446655440000")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(
            resp_uuid.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static(
                "550e8400-e29b-41d4-a716-446655440000"
            ))
        );
        assert_eq!(
            resp_uuid.headers().get(HEADER_REQUEST_ID),
            Some(&HeaderValue::from_static(
                "550E8400-E29B-41D4-A716-446655440000"
            ))
        );

        // Non-UUID request_id -> generates UUIDv7 for correlation_id, keeps external request_id
        let resp_non_uuid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(HEADER_REQUEST_ID, "ext-req-99")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        let corr = resp_non_uuid
            .headers()
            .get(HEADER_CORRELATION_ID)
            .and_then(|v| v.to_str().ok())
            .expect("correlation header");
        assert!(is_canonical_uuid(corr));
        assert_eq!(&corr[14..15], "7");
        assert_eq!(
            Uuid::try_parse(corr)
                .expect("valid v7")
                .get_timestamp()
                .expect("v7 timestamp")
                .to_unix(),
            (1_760_000_001, 0)
        );
        assert_eq!(
            resp_non_uuid.headers().get(HEADER_REQUEST_ID),
            Some(&HeaderValue::from_static("ext-req-99"))
        );

        // Non-36-char UUID variants (32-char simple / URN) are rejected as non-canonical and get UUIDv7.
        for non_canonical in [
            "550e8400e29b41d4a716446655440000",
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/ping")
                        .header(HEADER_REQUEST_ID, non_canonical)
                        .body(Body::empty())
                        .expect("valid request"),
                )
                .await
                .expect("oneshot");
            let generated = resp
                .headers()
                .get(HEADER_CORRELATION_ID)
                .and_then(|v| v.to_str().ok())
                .expect("correlation header");
            assert!(is_canonical_uuid(generated));
            assert_ne!(generated, non_canonical);
            assert_eq!(
                Uuid::try_parse(generated).expect("valid v7").get_version(),
                Some(uuid::Version::SortRand)
            );
            assert_eq!(
                resp.headers()
                    .get(HEADER_REQUEST_ID)
                    .and_then(|v| v.to_str().ok()),
                Some(non_canonical)
            );
        }
    }

    #[tokio::test]
    async fn observation_hook_emits_dropped_outcome_when_request_future_is_cancelled() {
        let hook = Arc::new(TestHook::default());
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered = Arc::new(tokio::sync::Mutex::new(Some(entered_tx)));

        let router = Router::new().route(
            "/hang",
            get(move || {
                let entered = Arc::clone(&entered);
                async move {
                    if let Some(tx) = entered.lock().await.take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    "never"
                }
            }),
        );

        let app = with_observation(
            router,
            ObservationConfig::new().with_hook(Arc::clone(&hook) as Arc<dyn ObservationHook>),
        );

        let handle = tokio::spawn(async move {
            let _ = app
                .oneshot(
                    Request::builder()
                        .uri("/hang")
                        .header(HEADER_CORRELATION_ID, "corr-drop")
                        .body(Body::empty())
                        .expect("valid request"),
                )
                .await;
        });

        entered_rx.await.expect("handler entered");
        handle.abort();
        let _ = handle.await;

        let completions = hook.completions.lock().expect("lock completions");
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].outcome, RequestOutcome::Dropped);
        assert_eq!(completions[0].status, None);
        assert_eq!(completions[0].route, "/hang");
        assert_eq!(completions[0].correlation_id, "corr-drop");
    }
}
