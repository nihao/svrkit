//! Request observation middleware, single `http.request` tracing span, and drop-safe completion
//! hooks.

use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use svrkit_core::{Clock as _, DiagnosticRedactor};
use svrkit_http::ProblemPolicy;
use svrkit_runtime::clock::EpochClock;
use tracing::Instrument as _;

use crate::response::scope_problem_policy;

use super::context::{
    CURRENT_OBSERVED_CONTEXT, CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID,
    ObservedContext, route_template,
};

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
            clock: Arc::new(move || clock.now_ms().as_millis()),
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
        self.with_clock_fn(Arc::new(move || clock.now_ms().as_millis()))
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
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::sync::Mutex;

    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use crate::observation::context::{
        current_correlation_id, current_observed_context, current_request_id, is_canonical_uuid,
        spawn_with_observed_context,
    };

    use super::*;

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

        let clock = EpochClock::fixed(svrkit_core::EpochMs::from_millis(1_760_000_000_500));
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
    async fn observation_strategy_canonical_uuid_or_generate_behaves_correctly() {
        let clock = EpochClock::fixed(svrkit_core::EpochMs::from_millis(1_760_000_001_000));
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let app = with_observation(
            router,
            ObservationConfig::new()
                .with_clock(clock)
                .with_strategy(CorrelationIdStrategy::CanonicalUuidOrGenerate),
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
