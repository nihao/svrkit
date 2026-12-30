//! Zero-`Box::pin` (`pin_project!`), zero-`task_local!` [`RequestContextLayer`] &
//! [`RequestContextService`].

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::protocol::{ProblemPolicy, render_problem_with_options};
use bytes::Bytes;
use http::request::Parts as RequestParts;
use http::response::Parts as ResponseParts;
use http::{HeaderName, HeaderValue, Method, Request, Response, header};
use pin_project_lite::pin_project;
use svrkit_core::runtime::{EpochClock, OsIdGenerator};
use svrkit_core::{
    Clock as _, DiagnosticRedactor, IdGenerator, SafeDiagnosticError, format_safe_diagnostic,
};
use tower::{Layer, Service};

use crate::layer::context::{
    CorrelationIdStrategy, DiagnosticErrorExtension, RequestContext, ServerErrorLogged,
    UNMATCHED_ROUTE_LABEL, build_problem_observation, redactor_addr, serialize_problem_bytes,
};
use crate::protocol::problem::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, PROBLEM_JSON_CONTENT_TYPE,
};

/// Terminal outcome of an observed HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// Response headers were produced normally by the inner service.
    Headers,
    /// Request future was cancelled or dropped before a response was produced.
    Dropped,
}

/// Zero-allocation-when-unused per-request slot allowing [`RequestContextHook::on_response`] to
/// attach typed response metadata forwarded to [`RequestContextHook::on_finish`].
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
    /// Stores typed response metadata for retrieval in [`RequestContextHook::on_finish`].
    pub fn set<T: Send + Sync + 'static>(&mut self, val: T) {
        self.0 = Some(Box::new(val));
    }

    /// Retrieves a reference to the stored typed metadata if present and matching `T`.
    #[must_use]
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.0.as_deref().and_then(|val| val.downcast_ref::<T>())
    }
}

/// Telemetry summary passed to [`RequestContextHook::on_finish`] when a request completes or drops.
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
    /// Retrieves typed response metadata attached via [`ResponseMetaSlot::set`].
    #[must_use]
    pub fn response_meta<T: 'static>(&self) -> Option<&T> {
        self.response_meta.and_then(|val| val.downcast_ref::<T>())
    }
}

/// Pluggable lifecycle hook for response inspection and drop-safe request completion telemetry.
pub trait RequestContextHook: Send + Sync + 'static {
    /// Invoked immediately after the inner service produces a response (and after Problem Details
    /// re-rendering), before correlation headers are echoed.
    fn on_response(
        &self,
        _ctx: &RequestContext,
        _response_parts: &mut ResponseParts,
        _meta: &mut ResponseMetaSlot,
    ) {
    }

    /// Invoked from a `Drop` guard when the request completes normally or is cancelled/dropped.
    fn on_finish(&self, _completion: &RequestCompletion<'_>) {}
}

/// Callback invoked on request entry to enrich [`RequestContext`].
pub type ContextEnricher = Arc<dyn Fn(&RequestParts, &mut RequestContext) + Send + Sync>;
/// Custom route-template extractor (e.g., Axum's `MatchedPath`).
pub type RouteExtractor = Arc<dyn Fn(&RequestParts) -> Option<String> + Send + Sync>;

/// Flat dual-class configuration for [`RequestContextLayer`].
#[non_exhaustive]
#[derive(Clone)]
pub struct RequestContextConfig {
    /// Wall-clock source used for request timestamps and latency measurement.
    pub clock: EpochClock,
    /// UUIDv7 [`IdGenerator`] used for generated request/correlation IDs.
    pub id_generator: Arc<dyn IdGenerator>,
    /// Header extraction/generation strategy for `x-request-id` and `x-correlation-id`.
    pub strategy: CorrelationIdStrategy,
    /// Enables or disables emitting a single structured `http.request` tracing span (`INFO`).
    pub http_trace: bool,
    /// [`ProblemPolicy`] injected into request extensions and used to re-render RFC 9457 errors.
    pub problem_policy: ProblemPolicy,
    /// Optional [`DiagnosticRedactor`] used when formatting redacted `5xx` diagnostic logs.
    pub diagnostic_redactor: Option<DiagnosticRedactor>,
    /// Optional [`RequestContextHook`] for response inspection and drop-safe completion metrics.
    pub hook: Option<Arc<dyn RequestContextHook>>,
    /// Optional callback invoked on request entry to enrich [`RequestContext`].
    pub context_enricher: Option<ContextEnricher>,
    /// Optional custom route-template extractor (e.g., Axum's `MatchedPath`).
    pub route_extractor: Option<RouteExtractor>,
}

impl Default for RequestContextConfig {
    fn default() -> Self {
        Self {
            clock: EpochClock::system(),
            id_generator: Arc::new(OsIdGenerator::new()),
            strategy: CorrelationIdStrategy::default(),
            http_trace: true,
            problem_policy: ProblemPolicy::default(),
            diagnostic_redactor: None,
            hook: None,
            context_enricher: None,
            route_extractor: None,
        }
    }
}

impl fmt::Debug for RequestContextConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContextConfig")
            .field("clock", &self.clock)
            .field("strategy", &self.strategy)
            .field("http_trace", &self.http_trace)
            .field("problem_policy", &self.problem_policy)
            .field(
                "has_diagnostic_redactor",
                &self.diagnostic_redactor.is_some(),
            )
            .field("has_hook", &self.hook.is_some())
            .field("has_context_enricher", &self.context_enricher.is_some())
            .field("has_route_extractor", &self.route_extractor.is_some())
            .finish()
    }
}

impl RequestContextConfig {
    /// Creates a [`RequestContextConfig`] with system clock, OS UUIDv7 generator, default
    /// [`CorrelationIdStrategy`], single `http.request` tracing span enabled, and default
    /// [`ProblemPolicy`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl svrkit_core::config::ValidateConfig for RequestContextConfig {
    fn validate(&self, _issues: &mut svrkit_core::config::ConfigIssues) {}
}

/// Tower [`Layer`] creating a [`RequestContextService`].
#[derive(Debug, Clone, Default)]
pub struct RequestContextLayer {
    config: RequestContextConfig,
}

impl RequestContextLayer {
    /// Creates a [`RequestContextLayer`] from `config`.
    #[must_use]
    pub const fn new(config: RequestContextConfig) -> Self {
        Self { config }
    }

    /// Borrows the underlying [`RequestContextConfig`].
    #[must_use]
    pub const fn config(&self) -> &RequestContextConfig {
        &self.config
    }
}

impl<S> Layer<S> for RequestContextLayer {
    type Service = RequestContextService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestContextService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Tower [`Service`] propagating [`RequestContext`], [`ProblemPolicy`], and optional
/// [`DiagnosticRedactor`] via request extensions, emitting a single `http.request` span,
/// re-rendering RFC 9457 Problem Details, and logging `5xx` diagnostics once without `Box::pin`
/// or `tokio::task_local!`.
#[derive(Debug, Clone)]
pub struct RequestContextService<S> {
    inner: S,
    config: RequestContextConfig,
}

impl<S> RequestContextService<S> {
    /// Wraps `inner` with `config`.
    #[must_use]
    pub const fn new(inner: S, config: RequestContextConfig) -> Self {
        Self { inner, config }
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
    hook: Option<Arc<dyn RequestContextHook>>,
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

pin_project! {
    /// Zero-`Box::pin` HTTP body wrapper holding the request completion RAII guard until the
    /// response body reaches EOF, errors, or is dropped mid-stream.
    pub struct CompletionBody<B> {
        #[pin]
        inner: B,
        guard: Option<CompletionGuard>,
    }
}

impl<B> CompletionBody<B> {
    const fn untracked(inner: B) -> Self {
        Self { inner, guard: None }
    }

    const fn tracked(inner: B, guard: CompletionGuard) -> Self {
        Self {
            inner,
            guard: Some(guard),
        }
    }
}

impl<B: http_body::Body> http_body::Body for CompletionBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                *this.guard = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                *this.guard = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if this.inner.is_end_stream() {
                    *this.guard = None;
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Zero-`Box::pin` response future returned by [`RequestContextService`].
    pub struct RequestContextFuture<F> {
        #[pin]
        inner: F,
        span: Option<tracing::Span>,
        guard: Option<CompletionGuard>,
        config: RequestContextConfig,
        ctx: RequestContext,
        effective_redactor: Option<DiagnosticRedactor>,
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for RequestContextService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: http_body::Body + From<Bytes>,
{
    type Response = Response<CompletionBody<ResBody>>;
    type Error = S::Error;
    type Future = RequestContextFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let started = Instant::now();
        let started_at = self.config.clock.now_ms();

        let (mut parts, body) = req.into_parts();
        let ctx = if let Some(existing_ctx) = parts.extensions.get::<RequestContext>().cloned() {
            existing_ctx
        } else {
            let mut resolved = self.config.strategy.resolve(
                &parts.headers,
                started_at,
                self.config.id_generator.as_ref(),
            );
            if let Some(enricher) = &self.config.context_enricher {
                enricher(&parts, &mut resolved);
            }
            parts.extensions.insert(resolved.clone());
            resolved
        };

        let route = match &self.config.route_extractor {
            Some(extract) => extract(&parts).unwrap_or_else(|| UNMATCHED_ROUTE_LABEL.to_owned()),
            None => parts.uri.path().to_owned(),
        };
        let method = static_method_str(&parts.method);

        let effective_redactor = self
            .config
            .diagnostic_redactor
            .or_else(|| parts.extensions.get::<DiagnosticRedactor>().copied());

        parts.extensions.insert(self.config.problem_policy.clone());
        if let Some(redactor) = effective_redactor {
            parts.extensions.insert(redactor);
        }
        let req = Request::from_parts(parts, body);

        let span = self.config.http_trace.then(|| {
            tracing::info_span!(
                "http.request",
                method = %method,
                route = %route,
                request_id = %ctx.request_id(),
                correlation_id = %ctx.correlation_id(),
                enduser.id = tracing::field::Empty,
            )
        });

        let guard = CompletionGuard {
            route,
            method,
            started,
            correlation_id: ctx.correlation_id().to_owned(),
            request_id: ctx.request_id().to_owned(),
            status: None,
            outcome: RequestOutcome::Dropped,
            response_meta: None,
            hook: self.config.hook.clone(),
        };

        let inner = if let Some(ref s) = span {
            let _entered = s.enter();
            self.inner.call(req)
        } else {
            self.inner.call(req)
        };

        RequestContextFuture {
            inner,
            span,
            guard: Some(guard),
            config: self.config.clone(),
            ctx,
            effective_redactor,
        }
    }
}

impl<F, ResBody, E> Future for RequestContextFuture<F>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
    ResBody: http_body::Body + From<Bytes>,
{
    type Output = Result<Response<CompletionBody<ResBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let _entered = this.span.as_ref().map(tracing::Span::enter);

        match this.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(response)) => {
                let finalized = finalize_response(
                    response,
                    this.ctx,
                    this.config,
                    *this.effective_redactor,
                    this.guard.take(),
                );
                Poll::Ready(Ok(finalized))
            }
        }
    }
}

fn finalize_response<ResBody>(
    response: Response<ResBody>,
    ctx: &RequestContext,
    config: &RequestContextConfig,
    effective_redactor: Option<DiagnosticRedactor>,
    mut guard: Option<CompletionGuard>,
) -> Response<CompletionBody<ResBody>>
where
    ResBody: http_body::Body + From<Bytes>,
{
    let (mut parts, mut body) = response.into_parts();

    if let Some(mut diag_ext) = parts.extensions.get::<DiagnosticErrorExtension>().cloned() {
        let policy = diag_ext
            .explicit_policy()
            .unwrap_or(&config.problem_policy)
            .clone();
        let base_trace = diag_ext
            .explicit_trace_ids()
            .cloned()
            .unwrap_or_else(|| ctx.to_trace_ids());
        let effective_trace = match diag_ext.explicit_request_id() {
            Some(req_id) => base_trace.with_explicit_request_id(req_id.to_owned()),
            None => base_trace,
        };
        let redactor = diag_ext.explicit_redactor().or(effective_redactor);
        let redactor_id = redactor_addr(redactor);

        let body_matches = diag_ext.is_body_rendered_for(&policy, &effective_trace);
        let fully_matches = diag_ext.is_fully_rendered_for(&policy, &effective_trace, redactor_id);
        let obs = if fully_matches
            && let Some(existing_obs) = parts
                .extensions
                .get::<crate::layer::context::ProblemObservation>()
                .cloned()
        {
            existing_obs
        } else {
            let doc = render_problem_with_options(
                diag_ext.application_error(),
                &effective_trace,
                &policy,
                diag_ext.render_options(),
            );
            if !body_matches {
                let (final_status, rendered_bytes) = serialize_problem_bytes(&doc);
                parts.status = final_status;
                parts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
                );
                body = ResBody::from(rendered_bytes);
            }
            diag_ext = diag_ext.with_rendered_for_context(
                policy.clone(),
                effective_trace.clone(),
                redactor_id,
            );
            let built = build_problem_observation(diag_ext.application_error(), &doc, redactor);
            parts.extensions.insert(built.clone());
            built
        };

        if (obs.is_server_error || obs.is_corrupt_fact) && !diag_ext.is_server_error_logged() {
            let diagnostic = obs
                .safe_diagnostic
                .as_deref()
                .unwrap_or(svrkit_core::error::DEFAULT_SAFE_DIAGNOSTIC_FALLBACK);
            tracing::error!(
                status = obs.status,
                code = %obs.code,
                correlation_id = %effective_trace.correlation_id,
                request_id = %ctx.request_id(),
                is_corrupt_fact = obs.is_corrupt_fact,
                diagnostic = %diagnostic,
                "http request failed with server error"
            );
            diag_ext.mark_server_error_logged();
        }
        parts.extensions.insert(diag_ext);
    } else if let Some(diag_err) = parts
        .extensions
        .get::<Arc<dyn SafeDiagnosticError>>()
        .cloned()
        && parts.status.is_server_error()
        && parts.extensions.get::<ServerErrorLogged>().is_none()
    {
        let diagnostic = format_safe_diagnostic(diag_err.as_ref(), effective_redactor);
        tracing::error!(
            status = parts.status.as_u16(),
            correlation_id = %ctx.correlation_id(),
            request_id = %ctx.request_id(),
            diagnostic = %diagnostic,
            "http request failed with server error"
        );
        parts.extensions.insert(ServerErrorLogged);
    }

    if let Some(hook) = &config.hook {
        let mut meta = ResponseMetaSlot::default();
        hook.on_response(ctx, &mut parts, &mut meta);
        if let Some(g) = &mut guard {
            g.response_meta = meta.0;
        }
    }

    if let Ok(val) = HeaderValue::from_str(ctx.correlation_id()) {
        parts
            .headers
            .insert(HeaderName::from_static(HEADER_CORRELATION_ID), val);
    }
    if let Ok(val) = HeaderValue::from_str(ctx.request_id()) {
        parts
            .headers
            .insert(HeaderName::from_static(HEADER_REQUEST_ID), val);
    }

    if let Some(g) = &mut guard {
        g.status = Some(parts.status.as_u16());
        g.outcome = RequestOutcome::Headers;
    }

    let wrapped_body = match guard {
        Some(g) if !body.is_end_stream() => CompletionBody::tracked(body, g),
        other => {
            drop(other);
            CompletionBody::untracked(body)
        }
    };

    Response::from_parts(parts, wrapped_body)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::layer::context::ProblemObservation;
    use crate::protocol::{ProblemPolicy, ProblemRenderOptions};
    use http::StatusCode;
    use http_body_util::{BodyExt as _, Full};
    use svrkit_core::{ApplicationError, DeterministicIdGenerator, DiagnosticRedactor, EpochMs};
    use tower::{ServiceBuilder, ServiceExt as _};

    use super::*;

    #[derive(Debug)]
    struct SecretSqlErr;

    impl fmt::Display for SecretSqlErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("secret_db_password=12345")
        }
    }

    impl std::error::Error for SecretSqlErr {}

    fn redact_sql(err: &(dyn std::error::Error + 'static)) -> Option<String> {
        err.is::<SecretSqlErr>()
            .then(|| "redacted_sql_error".to_owned())
    }

    #[derive(Clone)]
    struct BackpressureService {
        ready: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl Service<Request<Full<Bytes>>> for BackpressureService {
        type Response = Response<Full<Bytes>>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            if self.ready.load(Ordering::Acquire) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let ctx = req.extensions().get::<RequestContext>().cloned();
            let body = ctx
                .map(|c| c.correlation_id().to_owned())
                .unwrap_or_default();
            std::future::ready(Ok(Response::new(Full::from(Bytes::from(body)))))
        }
    }

    #[tokio::test]
    async fn preserves_poll_ready_backpressure_and_rerenders_problem_details()
    -> Result<(), Box<dyn std::error::Error>> {
        let ready = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));
        let id_gen = Arc::new(DeterministicIdGenerator::new(7));

        let mut ctx_cfg = RequestContextConfig::new();
        ctx_cfg.clock = clock.clone();
        ctx_cfg.id_generator = id_gen;
        ctx_cfg.http_trace = true;
        let layer = RequestContextLayer::new(ctx_cfg);

        let mut svc = layer.layer(BackpressureService {
            ready: Arc::clone(&ready),
            calls: Arc::clone(&calls),
        });

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(svc.poll_ready(&mut cx), Poll::Pending));

        ready.store(true, Ordering::Release);
        assert!(matches!(svc.poll_ready(&mut cx), Poll::Ready(Ok(()))));

        let resp = svc
            .call(
                Request::builder()
                    .uri("/ping")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let corr = resp
            .headers()
            .get(HEADER_CORRELATION_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or("missing correlation header")?
            .to_owned();
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(body.as_ref(), corr.as_bytes());

        // Verify Problem Details re-rendering and DiagnosticRedactor application.
        let policy =
            ProblemPolicy::new("urn:tower-test:problem:").with_fallback_5xx_title("Safe Tower 5xx");
        let mut err_cfg = RequestContextConfig::new();
        err_cfg.clock = clock;
        err_cfg.problem_policy = policy;
        err_cfg.diagnostic_redactor = Some(DiagnosticRedactor::new(redact_sql));
        let err_svc = ServiceBuilder::new()
            .layer(RequestContextLayer::new(err_cfg))
            .service_fn(|_req: Request<Full<Bytes>>| async {
                let app_err = Arc::new(
                    ApplicationError::internal("SQL_FAIL", "postgres://secret")
                        .with_detail("raw_secret")
                        .with_source(SecretSqlErr),
                );
                let mut resp = Response::new(Full::new(Bytes::from_static(b"{}")));
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                resp.extensions_mut()
                    .insert(DiagnosticErrorExtension::from_application_error(
                        app_err,
                        ProblemRenderOptions::new(),
                    ));
                Ok::<_, Infallible>(resp)
            });

        let err_resp = err_svc
            .oneshot(
                Request::builder()
                    .uri("/boom")
                    .header(HEADER_CORRELATION_ID, "corr-tower-500")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;

        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let obs = err_resp
            .extensions()
            .get::<ProblemObservation>()
            .ok_or("missing ProblemObservation")?
            .clone();
        assert_eq!(obs.safe_diagnostic.as_deref(), Some("redacted_sql_error"));
        assert!(obs.is_server_error);

        let err_bytes = err_resp.into_body().collect().await?.to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&err_bytes)?;
        assert_eq!(
            json.get("type").and_then(|v| v.as_str()),
            Some("urn:tower-test:problem:internal_error")
        );
        assert_eq!(
            json.get("title").and_then(|v| v.as_str()),
            Some("Safe Tower 5xx")
        );
        assert_eq!(
            json.get("correlationId").and_then(|v| v.as_str()),
            Some("corr-tower-500")
        );
        assert!(json.get("detail").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn drop_guard_reports_dropped_outcome_on_cancel() -> Result<(), Box<dyn std::error::Error>>
    {
        #[derive(Default)]
        struct CaptureHook(Mutex<Vec<RequestOutcome>>);
        impl RequestContextHook for CaptureHook {
            fn on_finish(&self, completion: &RequestCompletion<'_>) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.push(completion.outcome);
                }
            }
        }

        let hook = Arc::new(CaptureHook::default());
        let mut hook_cfg = RequestContextConfig::new();
        hook_cfg.hook = Some(Arc::clone(&hook) as Arc<dyn RequestContextHook>);
        let svc = ServiceBuilder::new()
            .layer(RequestContextLayer::new(hook_cfg))
            .service_fn(|_req: Request<Full<Bytes>>| async {
                std::future::pending::<()>().await;
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
            });

        let mut fut = Box::pin(
            svc.oneshot(
                Request::builder()
                    .uri("/hang")
                    .body(Full::new(Bytes::new()))?,
            ),
        );
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        drop(fut);

        let outcomes = hook.0.lock().map_err(|_| "lock poisoned")?.clone();
        assert_eq!(outcomes, vec![RequestOutcome::Dropped]);
        Ok(())
    }
}
