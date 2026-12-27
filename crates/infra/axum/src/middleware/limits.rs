//! Unified Problem-JSON request body limit (`413`), request timeout (`408`), concurrency
//! admission (`503`), and fallback (`404`/`405` preserving RFC 9110 `Allow`) middleware.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse as _, Response};
use http_body::Body as _;
use http_body_util::Limited;
use svrkit_core::ApplicationError;

use crate::headers::PROBLEM_JSON_CONTENT_TYPE;
use crate::health::{HEALTH_LIVE_PATH, HEALTH_READY_PATH};
use crate::middleware::admission::{AdmittedSlot, ConcurrencyBudget};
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

fn payload_too_large_response(max_bytes: usize) -> Response {
    ApiError::new(
        ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
            .with_detail(format!("Request body exceeds maximum of {max_bytes} bytes")),
    )
    .into_response()
}

/// Private response extension marker set by [`apply_timeout_layer`] so an outer
/// [`ConcurrencyBudget`] releases the slot immediately when the inner handler timed out.
#[derive(Clone, Copy)]
struct RequestTimedOut;

fn request_timeout_response(status: StatusCode) -> Response {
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
    let mut response = api_error.into_response();
    response.extensions_mut().insert(RequestTimedOut);
    response
}

async fn problem_not_found_handler() -> Response {
    ApiError::new(ApplicationError::not_found(
        "ROUTE_NOT_FOUND",
        "Route not found",
    ))
    .into_response()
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
            .layer(middleware::from_fn(
                move |req: Request, next: Next| async move {
                    enforce_body_limit(limit, req, next).await
                },
            )),
        None => router.layer(DefaultBodyLimit::disable()),
    }
}

async fn enforce_body_limit(max_bytes: usize, req: Request, next: Next) -> Response {
    if let Some(content_len) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && content_len > max_bytes
    {
        return payload_too_large_response(max_bytes);
    }

    let (parts, body) = req.into_parts();
    let limited_req = Request::from_parts(parts, Body::new(Limited::new(body, max_bytes)));
    let response = next.run(limited_req).await;

    if response.status() == StatusCode::PAYLOAD_TOO_LARGE && !is_problem_json(&response) {
        return payload_too_large_response(max_bytes);
    }

    response
}

/// Applies a per-router/per-group request header timeout returning unified
/// `application/problem+json` (default `408 REQUEST_TIMEOUT`).
///
/// This timeout bounds time-to-response-headers (`next.run(req)`), not post-header response body
/// streaming duration. For SSE / long-lived streaming endpoints, disable per-router request
/// timeouts via [`crate::routing::HttpPolicyConfig::with_request_timeout`] (`None`) or size this
/// duration for handshake only, and enforce post-header idle limits via
/// [`crate::response::SseConfig::with_idle_timeout`].
pub fn apply_timeout_layer<S>(
    router: Router<S>,
    status: StatusCode,
    duration: Duration,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(
        move |req: Request, next: Next| async move {
            match tokio::time::timeout(duration, next.run(req)).await {
                Ok(response) => response,
                Err(_) => request_timeout_response(status),
            }
        },
    ))
}

struct SlotHoldingBody {
    inner: Body,
    slot: Option<AdmittedSlot>,
}

impl http_body::Body for SlotHoldingBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.slot = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.slot = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if this.inner.is_end_stream() {
                    this.slot = None;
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

fn concurrency_exhausted_response() -> Response {
    let mut response = ApiError::new(ApplicationError::service_not_ready(
        "Concurrency budget exhausted",
    ))
    .with_no_store()
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

fn is_exempt_health_probe(req: &Request) -> bool {
    matches!(*req.method(), Method::GET | Method::HEAD)
        && matches!(req.uri().path(), HEALTH_LIVE_PATH | HEALTH_READY_PATH)
}

async fn run_with_admitted_slot(req: Request, next: Next, slot: AdmittedSlot) -> Response {
    let (mut parts, body) = next.run(req).await.into_parts();
    let timed_out = parts.extensions.remove::<RequestTimedOut>().is_some();
    if timed_out || body.is_end_stream() {
        drop(slot);
        return Response::from_parts(parts, body);
    }
    let tracked = Body::new(SlotHoldingBody {
        inner: body,
        slot: Some(slot),
    });
    Response::from_parts(parts, tracked)
}

/// Applies a per-router/per-group [`ConcurrencyBudget`] admission layer returning fail-closed
/// `503 SERVICE_NOT_READY` `application/problem+json` with `Retry-After: 1` when saturated.
///
/// The acquired concurrency slot is held through handler execution AND the full response body
/// lifetime (including streaming / SSE bodies) until EOF, stream error, or body drop. Empty
/// bodies (`is_end_stream() == true`), cancelled requests, and timed-out requests release their
/// slot immediately. Slots are owned by the response body rather than response extensions so
/// cloning extensions can never retain permits.
pub fn apply_concurrency_budget_layer<S>(
    router: Router<S>,
    budget: ConcurrencyBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let budget = budget.clone();
        async move {
            let slot = match acquire_timeout {
                Some(timeout) => budget.acquire_timeout(timeout).await.ok(),
                None => budget.try_acquire().ok(),
            };
            let Some(slot) = slot else {
                return concurrency_exhausted_response();
            };
            run_with_admitted_slot(req, next, slot).await
        }
    }))
}

/// Applies a global immediate-reject [`ConcurrencyBudget`] guardrail returning `503
/// SERVICE_NOT_READY` + `Retry-After: 1` when saturated, while exempting standard `GET`/`HEAD`
/// liveness and readiness probe endpoints (`/health/live`, `/health/ready`).
pub(crate) fn apply_global_concurrency_budget_layer<S>(
    router: Router<S>,
    max_in_flight: usize,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let budget = ConcurrencyBudget::new(max_in_flight);
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let budget = budget.clone();
        async move {
            if is_exempt_health_probe(&req) {
                return next.run(req).await;
            }
            let Ok(slot) = budget.try_acquire() else {
                return concurrency_exhausted_response();
            };
            run_with_admitted_slot(req, next, slot).await
        }
    }))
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
    router.layer(middleware::from_fn(normalize_fallback_responses))
}

async fn normalize_fallback_responses(req: Request, next: Next) -> Response {
    let response = next.run(req).await;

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
        .into_response();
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
        return problem_not_found_handler().await;
    }

    response
}
