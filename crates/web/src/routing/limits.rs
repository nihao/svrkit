//! Unified Problem-JSON request body limit (`413`), request timeout (`408`), concurrency
//! admission (`503`, backed by [`crate::layer::ConcurrencyLimitBodyLayer`]), and fallback
//! (`404`/`405` preserving RFC 9110 `Allow`) zero-`Box::pin` Tower middleware.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::layer::{
    ConcurrencyBudget, ConcurrencyLimitBodyLayer, RequestConcurrencyBudget, RequestTimedOut,
    StreamSubscriptionBudget,
};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{StatusCode, header};
use axum::response::Response;
use http_body::Body as _;
use http_body_util::Limited;
use pin_project_lite::pin_project;
use svrkit_core::ApplicationError;
use tower::{Layer, Service};

use crate::protocol::problem::PROBLEM_JSON_CONTENT_TYPE;
use crate::response::ApiError;

fn is_problem_json(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|media| media.eq_ignore_ascii_case(PROBLEM_JSON_CONTENT_TYPE))
        })
}

fn payload_too_large_response(max_bytes: usize, extensions: &axum::http::Extensions) -> Response {
    ApiError::new(
        ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
            .with_detail(format!("Request body exceeds maximum of {max_bytes} bytes")),
    )
    .into_response_for_extensions(extensions)
}

fn request_timeout_response(status: StatusCode, extensions: &axum::http::Extensions) -> Response {
    let api_error = match status {
        StatusCode::REQUEST_TIMEOUT => ApiError::new(ApplicationError::timeout(
            "REQUEST_TIMEOUT",
            "Request Timeout",
        )),
        StatusCode::GATEWAY_TIMEOUT => ApiError::new(ApplicationError::gateway_timeout(
            "GATEWAY_TIMEOUT",
            "Gateway Timeout",
        )),
        other => ApiError::new(ApplicationError::timeout(
            "REQUEST_TIMEOUT",
            "Request Timeout",
        ))
        .with_status(other),
    };
    let mut response = api_error.into_response_for_extensions(extensions);
    response.extensions_mut().insert(RequestTimedOut);
    response
}

fn not_found_problem_response(extensions: &axum::http::Extensions) -> Response {
    ApiError::new(ApplicationError::not_found(
        "ROUTE_NOT_FOUND",
        "Route not found",
    ))
    .into_response_for_extensions(extensions)
}

fn clone_problem_extensions(ext: &axum::http::Extensions) -> axum::http::Extensions {
    let mut out = axum::http::Extensions::new();
    if let Some(ctx) = ext.get::<crate::layer::RequestContext>() {
        out.insert(ctx.clone());
    }
    if let Some(policy) = ext.get::<crate::protocol::ProblemPolicy>() {
        out.insert(policy.clone());
    }
    if let Some(redactor) = ext.get::<svrkit_core::DiagnosticRedactor>() {
        out.insert(*redactor);
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct BodyLimitLayer {
    max_bytes: usize,
}

impl<S> Layer<S> for BodyLimitLayer {
    type Service = BodyLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BodyLimitService {
            inner,
            max_bytes: self.max_bytes,
        }
    }
}

#[derive(Debug, Clone)]
struct BodyLimitService<S> {
    inner: S,
    max_bytes: usize,
}

pin_project! {
    #[project = BodyLimitFutureProj]
    enum BodyLimitFuture<F> {
        Immediate {
            response: Option<Response>,
        },
        Inner {
            #[pin]
            fut: F,
            max_bytes: usize,
            extensions: axum::http::Extensions,
        },
    }
}

impl<F, E> Future for BodyLimitFuture<F>
where
    F: Future<Output = Result<Response, E>>,
{
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            BodyLimitFutureProj::Immediate { response } => match response.take() {
                Some(resp) => Poll::Ready(Ok(resp)),
                None => Poll::Pending,
            },
            BodyLimitFutureProj::Inner {
                fut,
                max_bytes,
                extensions,
            } => match fut.poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(response)) => {
                    if response.status() == StatusCode::PAYLOAD_TOO_LARGE
                        && !is_problem_json(&response)
                    {
                        Poll::Ready(Ok(payload_too_large_response(*max_bytes, extensions)))
                    } else {
                        Poll::Ready(Ok(response))
                    }
                }
            },
        }
    }
}

impl<S> Service<Request> for BodyLimitService<S>
where
    S: Service<Request, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BodyLimitFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        if let Some(content_len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && content_len > self.max_bytes
        {
            let response = payload_too_large_response(self.max_bytes, req.extensions());
            return BodyLimitFuture::Immediate {
                response: Some(response),
            };
        }

        let extensions = clone_problem_extensions(req.extensions());
        let (parts, body) = req.into_parts();
        let limited_req = Request::from_parts(parts, Body::new(Limited::new(body, self.max_bytes)));
        BodyLimitFuture::Inner {
            fut: self.inner.call(limited_req),
            max_bytes: self.max_bytes,
            extensions,
        }
    }
}

/// Applies per-router/per-group request body byte limit returning unified `413 PAYLOAD_TOO_LARGE`
/// `application/problem+json` for both declared `Content-Length` and streaming bodies.
///
/// Overrides Axum's default 2 MiB [`DefaultBodyLimit`] so groups may configure limits smaller or
/// larger than 2 MiB (for example `64 KiB` vs `10 MiB` in the same application).
pub fn apply_body_limit_layer<S>(router: Router<S>, max_bytes: Option<usize>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    match max_bytes {
        Some(limit) => router
            .layer(DefaultBodyLimit::max(limit))
            .layer(BodyLimitLayer { max_bytes: limit }),
        None => router.layer(DefaultBodyLimit::disable()),
    }
}

#[derive(Debug, Clone, Copy)]
struct RequestTimeoutLayer {
    status: StatusCode,
    duration: Duration,
}

impl<S> Layer<S> for RequestTimeoutLayer {
    type Service = RequestTimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestTimeoutService {
            inner,
            status: self.status,
            duration: self.duration,
        }
    }
}

#[derive(Debug, Clone)]
struct RequestTimeoutService<S> {
    inner: S,
    status: StatusCode,
    duration: Duration,
}

pin_project! {
    struct RequestTimeoutFuture<F> {
        #[pin]
        fut: F,
        #[pin]
        sleep: tokio::time::Sleep,
        status: StatusCode,
        extensions: axum::http::Extensions,
    }
}

impl<F, E> Future for RequestTimeoutFuture<F>
where
    F: Future<Output = Result<Response, E>>,
{
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if let Poll::Ready(res) = this.fut.poll(cx) {
            return Poll::Ready(res);
        }
        if this.sleep.poll(cx).is_ready() {
            return Poll::Ready(Ok(request_timeout_response(*this.status, this.extensions)));
        }
        Poll::Pending
    }
}

impl<S> Service<Request> for RequestTimeoutService<S>
where
    S: Service<Request, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = RequestTimeoutFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let extensions = clone_problem_extensions(req.extensions());
        RequestTimeoutFuture {
            fut: self.inner.call(req),
            sleep: tokio::time::sleep(self.duration),
            status: self.status,
            extensions,
        }
    }
}

/// Applies a per-router/per-group request header timeout returning unified
/// `application/problem+json` (default `408 REQUEST_TIMEOUT`).
///
/// This timeout bounds time-to-response-headers, not post-header response body streaming duration.
/// For SSE / long-lived streaming endpoints, disable per-router request timeouts via
/// [`crate::routing::HttpPolicyConfig::request_timeout`] (`None`) or size this duration for
/// handshake only, and enforce post-header idle limits via
/// [`crate::response::SseConfig::idle_timeout`].
pub fn apply_timeout_layer<S>(
    router: Router<S>,
    status: StatusCode,
    duration: Duration,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(RequestTimeoutLayer { status, duration })
}

/// Applies a per-router/per-group [`ConcurrencyBudget`] admission layer backed by
/// [`crate::layer::ConcurrencyLimitBodyLayer`], returning fail-closed `503 SERVICE_NOT_READY`
/// `application/problem+json` with `Retry-After: 1` when saturated.
pub fn apply_concurrency_budget_layer<S>(
    router: Router<S>,
    budget: ConcurrencyBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(ConcurrencyLimitBodyLayer::from_budget(budget).with_acquire_timeout(acquire_timeout))
}

/// Applies a dual-budget [`ConcurrencyLimitBodyLayer`] separating short request-response
/// concurrency ([`RequestConcurrencyBudget`]) from long-lived streams
/// ([`StreamSubscriptionBudget`]) while exempting `GET`/`HEAD` `/health/live` and `/health/ready`.
pub fn apply_dual_concurrency_budget_layer<S>(
    router: Router<S>,
    request_budget: RequestConcurrencyBudget,
    stream_budget: StreamSubscriptionBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ConcurrencyLimitBodyLayer::new(request_budget, stream_budget)
            .with_acquire_timeout(acquire_timeout),
    )
}

/// Applies a stream-only [`StreamSubscriptionBudget`] admission layer for SSE / MCP sub-routers.
pub fn apply_stream_concurrency_budget_layer<S>(
    router: Router<S>,
    stream_budget: StreamSubscriptionBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ConcurrencyLimitBodyLayer::for_streams(stream_budget).with_acquire_timeout(acquire_timeout),
    )
}

/// Applies a global immediate-reject [`ConcurrencyLimitBodyLayer`] returning `503
/// SERVICE_NOT_READY` + `Retry-After: 1` when saturated, while exempting standard `GET`/`HEAD`
/// liveness and readiness probe endpoints (`/health/live`, `/health/ready`).
pub(crate) fn apply_global_concurrency_budget_layer<S>(
    router: Router<S>,
    max_in_flight: usize,
    max_stream_subscriptions: Option<usize>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let req_budget = RequestConcurrencyBudget::new(max_in_flight);
    let layer = match max_stream_subscriptions {
        Some(max_streams) => {
            ConcurrencyLimitBodyLayer::new(req_budget, StreamSubscriptionBudget::new(max_streams))
        }
        None => ConcurrencyLimitBodyLayer::for_requests(req_budget),
    };
    router.layer(layer)
}

#[derive(Debug, Clone, Copy)]
struct ProblemFallbacksLayer;

impl<S> Layer<S> for ProblemFallbacksLayer {
    type Service = ProblemFallbacksService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ProblemFallbacksService { inner }
    }
}

#[derive(Debug, Clone)]
struct ProblemFallbacksService<S> {
    inner: S,
}

pin_project! {
    struct ProblemFallbacksFuture<F> {
        #[pin]
        fut: F,
        extensions: axum::http::Extensions,
    }
}

impl<F, E> Future for ProblemFallbacksFuture<F>
where
    F: Future<Output = Result<Response, E>>,
{
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.fut.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(response)) => {
                Poll::Ready(Ok(normalize_fallback_response(response, this.extensions)))
            }
        }
    }
}

impl<S> Service<Request> for ProblemFallbacksService<S>
where
    S: Service<Request, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = ProblemFallbacksFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let extensions = clone_problem_extensions(req.extensions());
        ProblemFallbacksFuture {
            fut: self.inner.call(req),
            extensions,
        }
    }
}

fn normalize_fallback_response(
    response: Response,
    extensions: &axum::http::Extensions,
) -> Response {
    if response.status() == StatusCode::METHOD_NOT_ALLOWED
        && !is_problem_json(&response)
        && response.headers().get(header::CONTENT_TYPE).is_none()
        && response.body().is_end_stream()
    {
        let allow_values: Vec<_> = response
            .headers()
            .get_all(header::ALLOW)
            .iter()
            .cloned()
            .collect();
        let mut problem = ApiError::new(ApplicationError::unsupported_operation(
            "METHOD_NOT_ALLOWED",
            "Method Not Allowed",
        ))
        .into_response_for_extensions(extensions);
        for allow in allow_values {
            problem.headers_mut().append(header::ALLOW, allow);
        }
        return problem;
    }

    // Upgrade Axum's default empty 404 without clobbering custom fallbacks or handler-produced
    // 404 responses that carry a non-empty body or explicit Content-Type.
    if response.status() == StatusCode::NOT_FOUND
        && response.headers().get(header::CONTENT_TYPE).is_none()
        && response.body().is_end_stream()
    {
        return not_found_problem_response(extensions);
    }

    response
}

/// Installs unified RFC 9457 Problem-JSON fallbacks for default empty `404 ROUTE_NOT_FOUND` and
/// RFC 9110 `405 METHOD_NOT_ALLOWED` (preserving the exact `Allow` header generated by Axum).
///
/// Existing custom fallbacks or handlers that return a non-empty body or explicit `Content-Type`
/// are preserved untouched rather than overwritten.
pub fn with_problem_fallbacks<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(ProblemFallbacksLayer)
}
