//! Dual-budget, zero-`Box::pin` (`pin_project_lite`) concurrency admission control with
//! response-body-lifetime RAII permits ([`PermitBoundBody`]).
//!
//! Explicitly separates [`RequestConcurrencyBudget`] (short request-response operations) from
//! [`StreamSubscriptionBudget`] (long-lived SSE / MCP streams) so active streaming subscriptions
//! can never starve short REST/API endpoints.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::request::Parts as RequestParts;
use http::{HeaderValue, Request, Response, header};
use pin_project_lite::pin_project;
use svrkit_core::ApplicationError;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tower::{Layer, Service};

use crate::layer::context::{is_exempt_health_probe, render_problem_response};

const DEFAULT_MAX_WAITERS_MULTIPLIER: usize = 8;
const MIN_DEFAULT_MAX_WAITERS: usize = 16;
const MAX_DEFAULT_WAITERS: usize = 1024;
const EVENT_STREAM_MEDIA_TYPE: &str = "text/event-stream";

/// Internal response extension marker set by timeout middleware so an outer
/// [`ConcurrencyLimitBodyLayer`] releases its permit immediately when the inner handler timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestTimedOut;

/// Errors returned when acquiring a slot from [`ConcurrencyBudget`].
#[derive(Debug, thiserror::Error)]
pub enum BudgetAcquireError {
    #[error("timed out after {timeout:?} waiting for concurrency budget slot")]
    Timeout {
        timeout: Duration,
        #[source]
        source: tokio::time::error::Elapsed,
    },
    #[error("concurrency budget waiter queue is full (max {max_waiters} queued)")]
    QueueFull { max_waiters: usize },
    #[error("concurrency budget is closed")]
    Closed,
}

/// RAII semaphore permit that drops its [`OwnedSemaphorePermit`] before waking any queued waiter.
#[derive(Debug)]
struct TrackedPermit {
    permit: Option<OwnedSemaphorePermit>,
    released: Arc<Notify>,
}

impl Drop for TrackedPermit {
    fn drop(&mut self) {
        self.permit = None;
        self.released.notify_one();
    }
}

/// Active concurrency permit released automatically via RAII `Drop`.
#[derive(Clone, Debug)]
pub struct AdmittedSlot {
    tracked: Arc<TrackedPermit>,
}

impl AdmittedSlot {
    /// Returns `true` while this slot holds an active semaphore permit.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.tracked.permit.is_some()
    }
}

/// Bounded in-flight concurrency budget with a capped waiter queue.
#[derive(Clone, Debug)]
pub struct ConcurrencyBudget {
    slots: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    released: Arc<Notify>,
    max_waiters: usize,
}

impl ConcurrencyBudget {
    /// Creates a budget allowing `max_in_flight` concurrent operations with a default waiter cap.
    #[must_use]
    pub fn new(max_in_flight: usize) -> Self {
        let max_waiters = max_in_flight
            .saturating_mul(DEFAULT_MAX_WAITERS_MULTIPLIER)
            .clamp(MIN_DEFAULT_MAX_WAITERS, MAX_DEFAULT_WAITERS);
        Self::with_max_waiters(max_in_flight, max_waiters)
    }

    /// Creates a budget with explicit in-flight and queued-waiter limits.
    #[must_use]
    pub fn with_max_waiters(max_in_flight: usize, max_waiters: usize) -> Self {
        let bounded_waiters = max_waiters.min(Semaphore::MAX_PERMITS);
        Self {
            slots: Arc::new(Semaphore::new(max_in_flight)),
            waiters: Arc::new(Semaphore::new(bounded_waiters)),
            released: Arc::new(Notify::new()),
            max_waiters: bounded_waiters,
        }
    }

    /// Returns the number of currently available in-flight slots.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.slots.available_permits()
    }

    /// Returns the number of currently available waiter queue slots.
    #[must_use]
    pub fn available_waiters(&self) -> usize {
        self.waiters.available_permits()
    }

    /// Closes this budget, waking any queued waiters immediately.
    pub fn close(&self) {
        self.slots.close();
        self.released.notify_waiters();
    }

    fn try_acquire_tracked(&self) -> Result<TrackedPermit, TryAcquireError> {
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .map(|permit| TrackedPermit {
                permit: Some(permit),
                released: Arc::clone(&self.released),
            })
    }

    /// Attempts to immediately acquire an in-flight slot without queueing.
    pub fn try_acquire(&self) -> Result<AdmittedSlot, TryAcquireError> {
        self.try_acquire_tracked().map(|tracked| AdmittedSlot {
            tracked: Arc::new(tracked),
        })
    }

    /// Acquires an in-flight slot, queueing up to `max_waiters` for at most `timeout`.
    pub async fn acquire_timeout(
        &self,
        timeout: Duration,
    ) -> Result<AdmittedSlot, BudgetAcquireError> {
        match self.try_acquire() {
            Ok(slot) => return Ok(slot),
            Err(TryAcquireError::Closed) => return Err(BudgetAcquireError::Closed),
            Err(TryAcquireError::NoPermits) => {}
        }
        let _waiter = self.waiters.try_acquire().map_err(|err| match err {
            TryAcquireError::NoPermits => BudgetAcquireError::QueueFull {
                max_waiters: self.max_waiters,
            },
            TryAcquireError::Closed => BudgetAcquireError::Closed,
        })?;
        match tokio::time::timeout(timeout, Arc::clone(&self.slots).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(AdmittedSlot {
                tracked: Arc::new(TrackedPermit {
                    permit: Some(permit),
                    released: Arc::clone(&self.released),
                }),
            }),
            Ok(Err(_)) => Err(BudgetAcquireError::Closed),
            Err(source) => Err(BudgetAcquireError::Timeout { timeout, source }),
        }
    }
}

/// Typed concurrency budget reserved exclusively for short request-response HTTP operations.
#[derive(Clone, Debug)]
pub struct RequestConcurrencyBudget(ConcurrencyBudget);

impl RequestConcurrencyBudget {
    /// Creates a short-request budget allowing `max_in_flight` concurrent requests.
    #[must_use]
    pub fn new(max_in_flight: usize) -> Self {
        Self(ConcurrencyBudget::new(max_in_flight))
    }

    /// Creates a short-request budget with explicit waiter queue cap.
    #[must_use]
    pub fn with_max_waiters(max_in_flight: usize, max_waiters: usize) -> Self {
        Self(ConcurrencyBudget::with_max_waiters(
            max_in_flight,
            max_waiters,
        ))
    }

    /// Wraps an existing [`ConcurrencyBudget`] as a short-request budget.
    #[must_use]
    pub const fn from_budget(budget: ConcurrencyBudget) -> Self {
        Self(budget)
    }

    /// Returns the number of currently available short-request permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.0.available_permits()
    }

    /// Borrows the underlying [`ConcurrencyBudget`].
    #[must_use]
    pub const fn as_budget(&self) -> &ConcurrencyBudget {
        &self.0
    }

    /// Attempts to acquire a short-request permit immediately.
    pub fn try_acquire(&self) -> Result<AdmittedSlot, TryAcquireError> {
        self.0.try_acquire()
    }

    /// Acquires a short-request permit within `timeout`.
    pub async fn acquire_timeout(
        &self,
        timeout: Duration,
    ) -> Result<AdmittedSlot, BudgetAcquireError> {
        self.0.acquire_timeout(timeout).await
    }
}

/// Typed concurrency budget reserved exclusively for long-lived streaming subscriptions
/// (SSE / MCP streams), preventing streaming traffic from starving short request-response calls.
#[derive(Clone, Debug)]
pub struct StreamSubscriptionBudget(ConcurrencyBudget);

impl StreamSubscriptionBudget {
    /// Creates a stream-subscription budget allowing `max_streams` concurrent long-lived streams.
    #[must_use]
    pub fn new(max_streams: usize) -> Self {
        Self(ConcurrencyBudget::new(max_streams))
    }

    /// Creates a stream-subscription budget with explicit waiter queue cap.
    #[must_use]
    pub fn with_max_waiters(max_streams: usize, max_waiters: usize) -> Self {
        Self(ConcurrencyBudget::with_max_waiters(
            max_streams,
            max_waiters,
        ))
    }

    /// Wraps an existing [`ConcurrencyBudget`] as a stream-subscription budget.
    #[must_use]
    pub const fn from_budget(budget: ConcurrencyBudget) -> Self {
        Self(budget)
    }

    /// Returns the number of currently available stream-subscription permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.0.available_permits()
    }

    /// Borrows the underlying [`ConcurrencyBudget`].
    #[must_use]
    pub const fn as_budget(&self) -> &ConcurrencyBudget {
        &self.0
    }

    /// Attempts to acquire a stream-subscription permit immediately.
    pub fn try_acquire(&self) -> Result<AdmittedSlot, TryAcquireError> {
        self.0.try_acquire()
    }

    /// Acquires a stream-subscription permit within `timeout`.
    pub async fn acquire_timeout(
        &self,
        timeout: Duration,
    ) -> Result<AdmittedSlot, BudgetAcquireError> {
        self.0.acquire_timeout(timeout).await
    }
}

/// Classification selecting which concurrency budget governs a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetKind {
    /// Short request-response HTTP endpoint ([`RequestConcurrencyBudget`]).
    Request,
    /// Long-lived SSE / MCP streaming subscription ([`StreamSubscriptionBudget`]).
    Stream,
}

type StreamClassifier = Arc<dyn Fn(&RequestParts) -> BudgetKind + Send + Sync>;

fn accepts_event_stream(parts: &RequestParts) -> bool {
    parts.headers.get_all(header::ACCEPT).iter().any(|val| {
        val.to_str().ok().is_some_and(|raw| {
            raw.split(',').any(|item| {
                item.split(';')
                    .next()
                    .map(str::trim)
                    .is_some_and(|media| media.eq_ignore_ascii_case(EVENT_STREAM_MEDIA_TYPE))
            })
        })
    })
}

fn is_event_stream_response<B>(response: &Response<B>) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map(str::trim)
        .is_some_and(|media| media.eq_ignore_ascii_case(EVENT_STREAM_MEDIA_TYPE))
}

pin_project! {
    /// Zero-`Box::pin` HTTP body wrapper binding an RAII concurrency permit to the full response
    /// body lifetime (releasing immediately on EOF, stream error, `is_end_stream()`, or `Drop`).
    pub struct PermitBoundBody<B> {
        #[pin]
        inner: B,
        permit: Option<TrackedPermit>,
    }
}

impl<B> PermitBoundBody<B> {
    /// Wraps `inner` without holding any concurrency permit.
    #[must_use]
    pub const fn untracked(inner: B) -> Self {
        Self {
            inner,
            permit: None,
        }
    }

    const fn tracked(inner: B, permit: TrackedPermit) -> Self {
        Self {
            inner,
            permit: Some(permit),
        }
    }
}

impl<B: http_body::Body> http_body::Body for PermitBoundBody<B> {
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
                *this.permit = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                *this.permit = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if this.inner.is_end_stream() {
                    *this.permit = None;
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

/// Zero-`Box::pin` Tower [`Layer`] enforcing dual-budget ([`RequestConcurrencyBudget`] +
/// [`StreamSubscriptionBudget`]) response-body-lifetime concurrency admission control.
///
/// - Exempts `GET`/`HEAD` `/health/live` and `/health/ready` by default.
/// - Immediately rejects (or rejects after bounded `acquire_timeout`) with RFC 9457
///   `503 SERVICE_NOT_READY` + `Retry-After: 1` + `Cache-Control: no-store`.
/// - Promotes SSE responses (`Content-Type: text/event-stream`) from the short-request budget to
///   the [`StreamSubscriptionBudget`] when a client omits `Accept: text/event-stream`, ensuring
///   long-lived streams never occupy short-request permits.
#[derive(Clone)]
pub struct ConcurrencyLimitBodyLayer {
    request_budget: ConcurrencyBudget,
    stream_budget: Option<ConcurrencyBudget>,
    acquire_timeout: Option<Duration>,
    exempt_health_probes: bool,
    stream_only: bool,
    classifier: Option<StreamClassifier>,
}

impl fmt::Debug for ConcurrencyLimitBodyLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurrencyLimitBodyLayer")
            .field(
                "request_available",
                &self.request_budget.available_permits(),
            )
            .field(
                "stream_available",
                &self
                    .stream_budget
                    .as_ref()
                    .map(ConcurrencyBudget::available_permits),
            )
            .field("acquire_timeout", &self.acquire_timeout)
            .field("exempt_health_probes", &self.exempt_health_probes)
            .field("stream_only", &self.stream_only)
            .field("has_classifier", &self.classifier.is_some())
            .finish()
    }
}

impl ConcurrencyLimitBodyLayer {
    /// Creates a dual-budget [`ConcurrencyLimitBodyLayer`] isolating short request-response
    /// traffic ([`RequestConcurrencyBudget`]) from long-lived streams
    /// ([`StreamSubscriptionBudget`]), with `/health/live` and `/health/ready` exempt by default.
    #[must_use]
    pub fn new(
        request_budget: RequestConcurrencyBudget,
        stream_budget: StreamSubscriptionBudget,
    ) -> Self {
        Self {
            request_budget: request_budget.0,
            stream_budget: Some(stream_budget.0),
            acquire_timeout: None,
            exempt_health_probes: true,
            stream_only: false,
            classifier: None,
        }
    }

    /// Creates a single-budget layer governing short requests with health probe exemption enabled.
    #[must_use]
    pub fn for_requests(request_budget: RequestConcurrencyBudget) -> Self {
        Self {
            request_budget: request_budget.0,
            stream_budget: None,
            acquire_timeout: None,
            exempt_health_probes: true,
            stream_only: false,
            classifier: None,
        }
    }

    /// Creates a stream-only layer governing an SSE/MCP sub-router with [`StreamSubscriptionBudget`].
    #[must_use]
    pub fn for_streams(stream_budget: StreamSubscriptionBudget) -> Self {
        Self {
            request_budget: stream_budget.0.clone(),
            stream_budget: Some(stream_budget.0),
            acquire_timeout: None,
            exempt_health_probes: true,
            stream_only: true,
            classifier: None,
        }
    }

    /// Creates a single-budget layer from a raw [`ConcurrencyBudget`] (health probe exemption off
    /// by default; call [`Self::with_exempt_health_probes`] to enable).
    #[must_use]
    pub const fn from_budget(budget: ConcurrencyBudget) -> Self {
        Self {
            request_budget: budget,
            stream_budget: None,
            acquire_timeout: None,
            exempt_health_probes: false,
            stream_only: false,
            classifier: None,
        }
    }

    /// Configures an optional bounded waiter timeout (`None` = immediate reject on saturation).
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Enables or disables exempting `GET`/`HEAD` `/health/live` and `/health/ready` probes.
    #[must_use]
    pub const fn with_exempt_health_probes(mut self, exempt: bool) -> Self {
        self.exempt_health_probes = exempt;
        self
    }

    /// Installs a custom classifier selecting [`BudgetKind::Request`] vs [`BudgetKind::Stream`]
    /// from incoming request parts (defaults to checking `Accept: text/event-stream`).
    #[must_use]
    pub fn with_stream_classifier<F>(mut self, classifier: F) -> Self
    where
        F: Fn(&RequestParts) -> BudgetKind + Send + Sync + 'static,
    {
        self.classifier = Some(Arc::new(classifier));
        self
    }
}

impl<S> Layer<S> for ConcurrencyLimitBodyLayer {
    type Service = ConcurrencyLimitBodyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ConcurrencyLimitBodyService {
            inner,
            config: self.clone(),
        }
    }
}

/// Zero-`Box::pin` Tower [`Service`] produced by [`ConcurrencyLimitBodyLayer`].
#[derive(Debug, Clone)]
pub struct ConcurrencyLimitBodyService<S> {
    inner: S,
    config: ConcurrencyLimitBodyLayer,
}

impl<S> ConcurrencyLimitBodyService<S> {
    fn classify(&self, parts: &RequestParts) -> BudgetKind {
        if self.config.stream_only {
            return BudgetKind::Stream;
        }
        if self.config.stream_budget.is_none() {
            return BudgetKind::Request;
        }
        if let Some(classifier) = &self.config.classifier {
            return classifier(parts);
        }
        if accepts_event_stream(parts) {
            BudgetKind::Stream
        } else {
            BudgetKind::Request
        }
    }
}

fn service_not_ready_response<ResBody>(
    extensions: &http::Extensions,
) -> Response<PermitBoundBody<ResBody>>
where
    ResBody: From<Bytes>,
{
    let headers = [(header::RETRY_AFTER, HeaderValue::from_static("1"))];
    let resp: Response<ResBody> = render_problem_response(
        ApplicationError::service_not_ready("Concurrency budget exhausted"),
        extensions,
        true,
        &headers,
    );
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, PermitBoundBody::untracked(body))
}

fn finalize_admitted_response<ResBody>(
    response: Response<ResBody>,
    permit: Option<TrackedPermit>,
    promote_stream: Option<&ConcurrencyBudget>,
    req_extensions: &http::Extensions,
) -> Response<PermitBoundBody<ResBody>>
where
    ResBody: http_body::Body + From<Bytes>,
{
    let (mut parts, body) = response.into_parts();
    let timed_out = parts.extensions.remove::<RequestTimedOut>().is_some();
    if timed_out || body.is_end_stream() {
        drop(permit);
        return Response::from_parts(parts, PermitBoundBody::untracked(body));
    }

    // If a short-request permit was acquired (e.g. client omitted `Accept: text/event-stream`),
    // promote SSE responses onto the dedicated StreamSubscriptionBudget and free the short-request
    // permit immediately so SSE streams can never starve REST/API endpoints.
    if let Some(stream_budget) = promote_stream
        && is_event_stream_response(&Response::from_parts(parts.clone_for_check(), ()))
    {
        drop(permit);
        match stream_budget.try_acquire_tracked() {
            Ok(stream_permit) => {
                return Response::from_parts(parts, PermitBoundBody::tracked(body, stream_permit));
            }
            Err(_) => {
                return service_not_ready_response(req_extensions);
            }
        }
    }

    match permit {
        Some(p) => Response::from_parts(parts, PermitBoundBody::tracked(body, p)),
        None => Response::from_parts(parts, PermitBoundBody::untracked(body)),
    }
}

trait PartsCheckExt {
    fn clone_for_check(&self) -> http::response::Parts;
}

impl PartsCheckExt for http::response::Parts {
    fn clone_for_check(&self) -> http::response::Parts {
        let mut resp = Response::new(());
        *resp.status_mut() = self.status;
        if let Some(ct) = self.headers.get(header::CONTENT_TYPE) {
            resp.headers_mut().insert(header::CONTENT_TYPE, ct.clone());
        }
        resp.into_parts().0
    }
}

pin_project! {
    /// Zero-`Box::pin` state-machine future returned by [`ConcurrencyLimitBodyService`].
    #[project = ConcurrencyFutureProj]
    pub enum ConcurrencyLimitBodyFuture<S, ReqBody, ResBody>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    {
        /// Immediate `503 SERVICE_NOT_READY` rejection (zero allocation).
        Immediate {
            response: Option<Response<PermitBoundBody<ResBody>>>,
        },
        /// Health-probe pass-through without acquiring a concurrency permit.
        Exempt {
            #[pin]
            inner: S::Future,
        },
        /// Permit already acquired; polling inner service future.
        Running {
            #[pin]
            inner: S::Future,
            permit: Option<TrackedPermit>,
            promote_stream: Option<ConcurrencyBudget>,
            req_extensions: http::Extensions,
        },
        /// Bounded waiter queue state when `acquire_timeout` is configured and permits are busy.
        Waiting {
            #[pin]
            notified: OwnedNotified,
            #[pin]
            sleep: tokio::time::Sleep,
            _waiter: OwnedSemaphorePermit,
            budget: ConcurrencyBudget,
            promote_stream: Option<ConcurrencyBudget>,
            inner: S,
            req: Option<Request<ReqBody>>,
        },
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ConcurrencyLimitBodyService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone,
    ResBody: http_body::Body + From<Bytes>,
{
    type Response = Response<PermitBoundBody<ResBody>>;
    type Error = S::Error;
    type Future = ConcurrencyLimitBodyFuture<S, ReqBody, ResBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if self.config.exempt_health_probes
            && is_exempt_health_probe(req.method(), req.uri().path())
        {
            return ConcurrencyLimitBodyFuture::Exempt {
                inner: self.inner.call(req),
            };
        }

        let (parts, body) = req.into_parts();
        let kind = self.classify(&parts);
        let (target_budget, promote_stream) = match kind {
            BudgetKind::Stream => (
                self.config
                    .stream_budget
                    .as_ref()
                    .unwrap_or(&self.config.request_budget),
                None,
            ),
            BudgetKind::Request => (
                &self.config.request_budget,
                self.config.stream_budget.clone(),
            ),
        };

        let saved_ext = clone_problem_extensions(&parts.extensions);

        match target_budget.try_acquire_tracked() {
            Ok(permit) => {
                let req = Request::from_parts(parts, body);
                ConcurrencyLimitBodyFuture::Running {
                    inner: self.inner.call(req),
                    permit: Some(permit),
                    promote_stream,
                    req_extensions: saved_ext,
                }
            }
            Err(TryAcquireError::Closed) => ConcurrencyLimitBodyFuture::Immediate {
                response: Some(service_not_ready_response(&saved_ext)),
            },
            Err(TryAcquireError::NoPermits) => {
                let Some(timeout) = self.config.acquire_timeout else {
                    return ConcurrencyLimitBodyFuture::Immediate {
                        response: Some(service_not_ready_response(&saved_ext)),
                    };
                };
                let Ok(waiter) = Arc::clone(&target_budget.waiters).try_acquire_owned() else {
                    return ConcurrencyLimitBodyFuture::Immediate {
                        response: Some(service_not_ready_response(&saved_ext)),
                    };
                };
                // Preserve Tower poll_ready invariant: swap the already-ready `self.inner` into
                // the Waiting state and replace `self.inner` with a fresh clone.
                let fresh = self.inner.clone();
                let ready_inner = std::mem::replace(&mut self.inner, fresh);
                let req = Request::from_parts(parts, body);
                ConcurrencyLimitBodyFuture::Waiting {
                    notified: Arc::clone(&target_budget.released).notified_owned(),
                    sleep: tokio::time::sleep(timeout),
                    _waiter: waiter,
                    budget: target_budget.clone(),
                    promote_stream,
                    inner: ready_inner,
                    req: Some(req),
                }
            }
        }
    }
}

fn clone_problem_extensions(ext: &http::Extensions) -> http::Extensions {
    let mut out = http::Extensions::new();
    if let Some(ctx) = ext.get::<crate::RequestContext>() {
        out.insert(ctx.clone());
    }
    if let Some(policy) = ext.get::<crate::protocol::ProblemPolicy>() {
        out.insert(policy.clone());
    }
    out
}

impl<S, ReqBody, ResBody> Future for ConcurrencyLimitBodyFuture<S, ReqBody, ResBody>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: http_body::Body + From<Bytes>,
{
    type Output = Result<Response<PermitBoundBody<ResBody>>, S::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match self.as_mut().project() {
                ConcurrencyFutureProj::Immediate { response } => {
                    if let Some(resp) = response.take() {
                        return Poll::Ready(Ok(resp));
                    }
                    return Poll::Pending;
                }
                ConcurrencyFutureProj::Exempt { inner } => {
                    return inner.poll(cx).map_ok(|resp| {
                        let (parts, body) = resp.into_parts();
                        Response::from_parts(parts, PermitBoundBody::untracked(body))
                    });
                }
                ConcurrencyFutureProj::Running {
                    inner,
                    permit,
                    promote_stream,
                    req_extensions,
                } => match inner.poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        *permit = None;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(resp)) => {
                        let finalized = finalize_admitted_response(
                            resp,
                            permit.take(),
                            promote_stream.as_ref(),
                            req_extensions,
                        );
                        return Poll::Ready(Ok(finalized));
                    }
                },
                ConcurrencyFutureProj::Waiting {
                    mut notified,
                    mut sleep,
                    budget,
                    promote_stream,
                    inner,
                    req,
                    ..
                } => {
                    // Register waiter interest BEFORE checking `try_acquire_tracked` so a
                    // concurrent permit drop can never cause a lost wakeup.
                    let _ = notified.as_mut().enable();
                    match budget.try_acquire_tracked() {
                        Ok(permit) => {
                            let Some(request) = req.take() else {
                                return Poll::Pending;
                            };
                            let saved_ext = clone_problem_extensions(request.extensions());
                            let next_fut = inner.call(request);
                            let promote = promote_stream.take();
                            self.set(Self::Running {
                                inner: next_fut,
                                permit: Some(permit),
                                promote_stream: promote,
                                req_extensions: saved_ext,
                            });
                            continue;
                        }
                        Err(TryAcquireError::Closed) => {
                            let ext = req
                                .as_ref()
                                .map(|r| clone_problem_extensions(r.extensions()))
                                .unwrap_or_default();
                            return Poll::Ready(Ok(service_not_ready_response(&ext)));
                        }
                        Err(TryAcquireError::NoPermits) => {
                            if sleep.as_mut().poll(cx).is_ready() {
                                let ext = req
                                    .as_ref()
                                    .map(|r| clone_problem_extensions(r.extensions()))
                                    .unwrap_or_default();
                                return Poll::Ready(Ok(service_not_ready_response(&ext)));
                            }
                            match notified.as_mut().poll(cx) {
                                Poll::Ready(()) => {
                                    notified.set(Arc::clone(&budget.released).notified_owned());
                                    continue;
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, Ordering};

    use http::StatusCode;
    use http_body::{Body as _, Frame};
    use http_body_util::{BodyExt as _, Full};
    use tower::{ServiceBuilder, ServiceExt as _};

    use super::*;

    struct HoldBody {
        step: u8,
        release: Arc<AtomicBool>,
    }

    impl From<Bytes> for HoldBody {
        fn from(_: Bytes) -> Self {
            Self {
                step: 2,
                release: Arc::new(AtomicBool::new(true)),
            }
        }
    }

    impl http_body::Body for HoldBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.step {
                0 => {
                    self.step = 1;
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"data: 1\n\n")))))
                }
                1 => {
                    if self.release.load(Ordering::Acquire) {
                        self.step = 2;
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"data: 2\n\n")))))
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
                _ => Poll::Ready(None),
            }
        }
    }

    #[tokio::test]
    async fn dual_budget_prevents_sse_streams_from_starving_short_requests_and_exempts_health()
    -> Result<(), Box<dyn std::error::Error>> {
        let req_budget = RequestConcurrencyBudget::new(1);
        let stream_budget = StreamSubscriptionBudget::new(1);
        let release = Arc::new(AtomicBool::new(false));
        let release_svc = Arc::clone(&release);

        let svc = ServiceBuilder::new()
            .layer(ConcurrencyLimitBodyLayer::new(
                req_budget.clone(),
                stream_budget.clone(),
            ))
            .service_fn(move |req: Request<Full<Bytes>>| {
                let release = Arc::clone(&release_svc);
                async move {
                    let mut resp = Response::new(HoldBody { step: 0, release });
                    if req.uri().path() == "/events" {
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/event-stream; charset=utf-8"),
                        );
                    }
                    Ok::<_, Infallible>(resp)
                }
            });

        // 1. Open an SSE subscription saturating `stream_budget` (1/1).
        let sse_resp = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/events")
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert_eq!(stream_budget.available_permits(), 0);
        assert_eq!(req_budget.available_permits(), 1);

        // 2. A second SSE subscription is immediately rejected with 503 + Retry-After: 1.
        let sse_shed = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/events")
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(sse_shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            sse_shed.headers().get(header::RETRY_AFTER),
            Some(&HeaderValue::from_static("1"))
        );

        // 3. Short REST endpoint STILL SUCCEEDS while stream budget is 100% saturated!
        let rest_resp = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orders")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(rest_resp.status(), StatusCode::OK);
        assert_eq!(req_budget.available_permits(), 0);

        // 4. Health probes STILL SUCCEED while BOTH budgets are 100% saturated!
        let live = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(live.status(), StatusCode::OK);

        let ready = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(ready.status(), StatusCode::OK);

        // 5. Dropping SSE body mid-stream immediately releases stream permit!
        drop(sse_resp);
        assert_eq!(stream_budget.available_permits(), 1);
        assert_eq!(req_budget.available_permits(), 0);

        // 6. Draining REST body to EOF releases short-request permit!
        release.store(true, Ordering::Release);
        let collected = rest_resp.into_body().collect().await?.to_bytes();
        assert_eq!(collected.as_ref(), b"data: 1\n\ndata: 2\n\n");
        assert_eq!(req_budget.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn sse_response_without_accept_header_promotes_to_stream_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let req_budget = RequestConcurrencyBudget::new(1);
        let stream_budget = StreamSubscriptionBudget::new(1);
        let release = Arc::new(AtomicBool::new(false));
        let release_svc = Arc::clone(&release);

        let svc = ServiceBuilder::new()
            .layer(ConcurrencyLimitBodyLayer::new(
                req_budget.clone(),
                stream_budget.clone(),
            ))
            .service_fn(move |_req: Request<Full<Bytes>>| {
                let release = Arc::clone(&release_svc);
                async move {
                    let mut resp = Response::new(HoldBody { step: 0, release });
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                    Ok::<_, Infallible>(resp)
                }
            });

        // Client omits `Accept: text/event-stream`, yet response is SSE -> promoted to stream budget!
        let resp = svc
            .oneshot(
                Request::builder()
                    .uri("/events")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(req_budget.available_permits(), 1);
        assert_eq!(stream_budget.available_permits(), 0);
        drop(resp);
        assert_eq!(stream_budget.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn bounded_waiter_timeout_and_cancel_safety_release_all_permits()
    -> Result<(), Box<dyn std::error::Error>> {
        let budget = ConcurrencyBudget::with_max_waiters(1, 2);
        let held = budget.try_acquire()?;

        let svc = ServiceBuilder::new()
            .layer(
                ConcurrencyLimitBodyLayer::from_budget(budget.clone())
                    .with_acquire_timeout(Some(Duration::from_millis(50))),
            )
            .service_fn(|_req: Request<Full<Bytes>>| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });

        // Timeout returns 503 + Retry-After: 1 and frees waiter slot.
        let timed_out = svc
            .clone()
            .oneshot(Request::builder().uri("/x").body(Full::new(Bytes::new()))?)
            .await?;
        assert_eq!(timed_out.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(budget.available_waiters(), 2);

        // Drop future mid-wait -> waiter slot is released cleanly.
        let mut svc_wait = svc.clone();
        let fut = svc_wait
            .ready()
            .await?
            .call(Request::builder().uri("/y").body(Full::new(Bytes::new()))?);
        assert_eq!(budget.available_waiters(), 1);
        drop(fut);
        assert_eq!(budget.available_waiters(), 2);

        // Releasing held permit wakes queued waiter and completes request!
        let svc_c = svc.clone();
        let handle = tokio::spawn(async move {
            svc_c
                .oneshot(
                    Request::builder()
                        .uri("/z")
                        .body(Full::new(Bytes::new()))
                        .ok()?,
                )
                .await
                .ok()
        });
        while budget.available_waiters() == 2 {
            tokio::task::yield_now().await;
        }
        drop(held);
        let resp = handle.await?.ok_or("expected response")?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.body().is_end_stream());
        drop(resp);
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(budget.available_waiters(), 2);
        Ok(())
    }
}
