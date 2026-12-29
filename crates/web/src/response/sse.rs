//! Zero-copy shared-`Bytes` Server-Sent Events (SSE) streaming with producer/subscriber
//! separation, immediate body-drop cancellation, in-place pinned timer reuse (zero per-frame
//! `Box::pin`), and `tracing::Span` propagation.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

pub use crate::protocol::sse::SseFrame;
use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use pin_project_lite::pin_project;
use serde::Serialize;
use svrkit_core::runtime::cancel::{CancelOnDrop, CancellationToken};
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{Clock as _, EpochMs};
use thiserror::Error;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, mpsc};
use tracing::Instrument as _;

/// Default bounded per-connection SSE queue capacity.
pub const DEFAULT_SSE_CAPACITY: usize = 32;

/// Header disabling reverse-proxy buffering (e.g. nginx) for SSE streams.
pub const HEADER_X_ACCEL_BUFFERING: &str = "x-accel-buffering";

/// Explicit backpressure strategy applied when a bounded SSE queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SseBackpressure {
    /// Async `send` awaits capacity, exerting direct backpressure on the producer.
    #[default]
    Block,
    /// Non-blocking publish drops the incoming frame and increments the drop counter.
    DropNewest,
    /// Non-blocking publish closes the lagging subscriber stream immediately.
    DisconnectSlowSubscriber,
}

/// Deterministic manual clock for driving SSE heartbeats and idle timeouts in tests without wall
/// clock sleeps.
#[derive(Clone)]
pub struct ManualSseClock {
    clock: EpochClock,
    notify: Arc<Notify>,
}

impl fmt::Debug for ManualSseClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualSseClock")
            .field("now_millis", &self.clock.now_ms().as_millis())
            .finish()
    }
}

impl ManualSseClock {
    /// Wraps a fixed [`EpochClock`] with wakeup notification for SSE timers.
    #[must_use]
    pub fn new(clock: EpochClock) -> Self {
        Self {
            clock,
            notify: Arc::new(Notify::new()),
        }
    }

    /// Creates a manual clock initialized to `initial_ms` milliseconds since UNIX epoch.
    #[must_use]
    pub fn fixed_millis(initial_ms: i64) -> Self {
        Self::new(EpochClock::fixed(EpochMs::from_millis(initial_ms)))
    }

    /// Returns the underlying [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns the current clock timestamp in milliseconds.
    #[must_use]
    pub fn now_millis(&self) -> i64 {
        self.clock.now_ms().as_millis()
    }

    /// Advances the clock by `delta` and wakes all SSE streams awaiting heartbeat/timeout deadlines.
    pub fn advance(&self, delta: Duration) {
        let _ = self.clock.advance(delta);
        self.notify.notify_waiters();
    }
}

/// Timer source driving SSE heartbeats and idle timeouts.
#[derive(Debug, Clone, Default)]
pub enum SseClock {
    /// Standard Tokio timer (compatible with `tokio::time::pause()`).
    #[default]
    Tokio,
    /// Deterministic manual clock driven by [`ManualSseClock::advance`].
    Manual(ManualSseClock),
}

pin_project! {
    /// Inline pinned SSE timer supporting zero-allocation in-place resets via
    /// `tokio::time::Sleep::reset` (for `SseClock::Tokio`) and `OwnedNotified` (for
    /// `SseClock::Manual`).
    #[project = SseTimerProj]
    enum SseTimer {
        Disabled,
        Tokio {
            #[pin]
            sleep: tokio::time::Sleep,
        },
        Manual {
            clock: ManualSseClock,
            deadline_ms: i64,
            #[pin]
            notified: OwnedNotified,
        },
    }
}

impl SseTimer {
    fn new(clock: &SseClock, duration: Option<Duration>) -> Self {
        let Some(dur) = duration else {
            return Self::Disabled;
        };
        match clock {
            SseClock::Tokio => Self::Tokio {
                sleep: tokio::time::sleep(dur),
            },
            SseClock::Manual(manual) => {
                let delta_ms = i64::try_from(dur.as_millis()).unwrap_or(i64::MAX);
                let deadline_ms = manual.now_millis().saturating_add(delta_ms);
                Self::Manual {
                    clock: manual.clone(),
                    deadline_ms,
                    notified: Arc::clone(&manual.notify).notified_owned(),
                }
            }
        }
    }

    /// Resets the timer deadline in place without allocating a new `Sleep` future.
    fn reset_in_place(self: Pin<&mut Self>, duration: Duration) {
        match self.project() {
            SseTimerProj::Disabled => {}
            SseTimerProj::Tokio { sleep } => {
                sleep.reset(tokio::time::Instant::now() + duration);
            }
            SseTimerProj::Manual {
                clock,
                deadline_ms,
                mut notified,
            } => {
                let delta_ms = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
                *deadline_ms = clock.now_millis().saturating_add(delta_ms);
                notified.set(Arc::clone(&clock.notify).notified_owned());
            }
        }
    }

    fn poll_elapsed(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match self.project() {
            SseTimerProj::Disabled => Poll::Pending,
            SseTimerProj::Tokio { sleep } => sleep.poll(cx),
            SseTimerProj::Manual {
                clock,
                deadline_ms,
                mut notified,
            } => loop {
                let _ = notified.as_mut().enable();
                if clock.now_millis() >= *deadline_ms {
                    return Poll::Ready(());
                }
                match notified.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        notified.set(Arc::clone(&clock.notify).notified_owned());
                    }
                    Poll::Pending => return Poll::Pending,
                }
            },
        }
    }
}

/// Flat dual-class configuration for [`spawn_sse_response`] and [`spawn_sequenced_sse_response`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SseConfig {
    /// Bounded channel queue capacity (`>= 1`, clamped at runtime).
    pub capacity: usize,
    /// Backpressure behavior when the bounded queue is full.
    pub backpressure: SseBackpressure,
    /// Optional periodic SSE keep-alive comment interval (`: keep-alive\n\n`).
    pub heartbeat: Option<Duration>,
    /// SSE keep-alive comment text (defaults to `"keep-alive"`).
    pub heartbeat_comment: Cow<'static, str>,
    /// Optional idle timeout closing the stream when no data frames arrive within the window.
    pub idle_timeout: Option<Duration>,
    /// Timer clock source ([`SseClock::Tokio`] by default).
    pub clock: SseClock,
    /// Optional external shutdown [`CancellationToken`] (e.g. triggered during server drain).
    pub shutdown: Option<CancellationToken>,
}

impl Default for SseConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_SSE_CAPACITY,
            backpressure: SseBackpressure::Block,
            heartbeat: None,
            heartbeat_comment: Cow::Borrowed("keep-alive"),
            idle_timeout: None,
            clock: SseClock::Tokio,
            shutdown: None,
        }
    }
}

impl SseConfig {
    /// Creates an [`SseConfig`] with explicit bounded `capacity` (`>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ..Self::default()
        }
    }

    #[must_use]
    fn effective_capacity(&self) -> usize {
        self.capacity.max(1)
    }
}

fn encode_comment_frame(comment: &str) -> Bytes {
    Bytes::from(crate::protocol::sse::format_sse_comment(comment))
}

/// Sequenced SSE frame whose wire `id:` field is always formatted from its monotonic `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedSseFrame {
    pub seq: u64,
    pub event: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
}

impl SequencedSseFrame {
    /// Creates a sequenced data-only frame (`id: <seq>`).
    #[must_use]
    pub fn new(seq: u64, data: impl Into<String>) -> Self {
        Self {
            seq,
            event: None,
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a sequenced named-event frame (`id: <seq>`, `event: <event>`).
    #[must_use]
    pub fn event(seq: u64, event: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            seq,
            event: Some(event.into()),
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a sequenced JSON-encoded frame.
    pub fn json<T: Serialize>(
        seq: u64,
        event: Option<&str>,
        payload: &T,
    ) -> Result<Self, serde_json::Error> {
        let data = serde_json::to_string(payload)?;
        Ok(Self {
            seq,
            event: event.map(str::to_owned),
            data,
            retry_ms: None,
        })
    }

    /// Converts this sequenced frame into an [`SseFrame`] with `id = Some(seq.to_string())`.
    #[must_use]
    pub fn into_sse_frame(self) -> SseFrame {
        SseFrame {
            id: Some(self.seq.to_string()),
            event: self.event,
            data: self.data,
            retry_ms: self.retry_ms,
        }
    }
}

/// Outcome of sending an SSE frame through [`SseSender`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseSendOutcome {
    /// Frame was queued into the bounded channel.
    Sent,
    /// Frame was dropped under [`SseBackpressure::DropNewest`].
    Dropped,
}

/// Error returned when the SSE subscriber has disconnected or been closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("SSE stream subscriber closed")]
pub struct SseClosedError;

/// Error returned by non-blocking [`SseSender::try_send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SseTrySendError {
    #[error("SSE bounded queue is full")]
    Full,
    #[error("SSE stream subscriber closed")]
    Closed,
}

/// Bounded producer handle passed to the task spawned by [`spawn_sse_response`].
#[derive(Clone)]
pub struct SseSender {
    tx: mpsc::Sender<SseFrame>,
    backpressure: SseBackpressure,
    capacity: usize,
    dropped: Arc<AtomicU64>,
    force_close: CancellationToken,
}

impl fmt::Debug for SseSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseSender")
            .field("capacity", &self.capacity)
            .field("backpressure", &self.backpressure)
            .field("closed", &self.is_closed())
            .field("dropped", &self.dropped_count())
            .finish()
    }
}

impl SseSender {
    /// Sends `frame` according to the configured [`SseBackpressure`] policy.
    pub async fn send(&self, frame: SseFrame) -> Result<SseSendOutcome, SseClosedError> {
        match self.backpressure {
            SseBackpressure::Block => self
                .tx
                .send(frame)
                .await
                .map(|()| SseSendOutcome::Sent)
                .map_err(|_| SseClosedError),
            SseBackpressure::DropNewest => match self.tx.try_send(frame) {
                Ok(()) => Ok(SseSendOutcome::Sent),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    Ok(SseSendOutcome::Dropped)
                }
                Err(mpsc::error::TrySendError::Closed(_)) => Err(SseClosedError),
            },
            SseBackpressure::DisconnectSlowSubscriber => match self.tx.try_send(frame) {
                Ok(()) => Ok(SseSendOutcome::Sent),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.force_close.cancel();
                    Err(SseClosedError)
                }
                Err(mpsc::error::TrySendError::Closed(_)) => Err(SseClosedError),
            },
        }
    }

    /// Attempts to enqueue `frame` without waiting, regardless of [`SseBackpressure::Block`].
    pub fn try_send(&self, frame: SseFrame) -> Result<SseSendOutcome, SseTrySendError> {
        match self.tx.try_send(frame) {
            Ok(()) => Ok(SseSendOutcome::Sent),
            Err(mpsc::error::TrySendError::Full(_)) => match self.backpressure {
                SseBackpressure::Block => Err(SseTrySendError::Full),
                SseBackpressure::DropNewest => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    Ok(SseSendOutcome::Dropped)
                }
                SseBackpressure::DisconnectSlowSubscriber => {
                    self.force_close.cancel();
                    Err(SseTrySendError::Closed)
                }
            },
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SseTrySendError::Closed),
        }
    }

    /// Returns `true` if the downstream response body has been dropped or force-closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed() || self.force_close.is_cancelled()
    }

    /// Returns the total number of frames dropped under [`SseBackpressure::DropNewest`].
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Returns the configured bounded channel capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

enum SseSource {
    EncodedBytes(mpsc::Receiver<Bytes>),
    DirectFrames(mpsc::Receiver<SseFrame>),
    SequencedFrames(mpsc::Receiver<SequencedSseFrame>),
}

impl SseSource {
    fn poll_next_bytes(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        match self {
            Self::EncodedBytes(rx) => rx.poll_recv(cx),
            Self::DirectFrames(rx) => rx
                .poll_recv(cx)
                .map(|opt| opt.map(|frame| Bytes::from(frame.encode()))),
            Self::SequencedFrames(rx) => rx
                .poll_recv(cx)
                .map(|opt| opt.map(|frame| Bytes::from(frame.into_sse_frame().encode()))),
        }
    }

    fn close(&mut self) {
        match self {
            Self::EncodedBytes(rx) => rx.close(),
            Self::DirectFrames(rx) => rx.close(),
            Self::SequencedFrames(rx) => rx.close(),
        }
    }
}

pin_project! {
    struct SseBody {
        source: SseSource,
        heartbeat_interval: Option<Duration>,
        heartbeat_bytes: Bytes,
        idle_timeout: Option<Duration>,
        #[pin]
        heartbeat_timer: SseTimer,
        #[pin]
        idle_timer: SseTimer,
        shutdown_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
        force_close_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
        _disconnect_guard: Option<CancelOnDrop>,
        closed: bool,
    }
}

impl SseBody {
    fn new(
        source: SseSource,
        config: &SseConfig,
        force_close: Option<CancellationToken>,
        disconnect_guard: Option<CancelOnDrop>,
    ) -> Self {
        let heartbeat_timer = SseTimer::new(&config.clock, config.heartbeat);
        let idle_timer = SseTimer::new(&config.clock, config.idle_timeout);
        let shutdown_fut = config.shutdown.clone().map(|token| {
            Box::pin(async move {
                token.cancelled().await;
            }) as Pin<Box<dyn Future<Output = ()> + Send>>
        });
        let force_close_fut = force_close.map(|token| {
            Box::pin(async move {
                token.cancelled().await;
            }) as Pin<Box<dyn Future<Output = ()> + Send>>
        });
        let heartbeat_bytes = encode_comment_frame(config.heartbeat_comment.as_ref());

        Self {
            source,
            heartbeat_interval: config.heartbeat,
            heartbeat_bytes,
            idle_timeout: config.idle_timeout,
            heartbeat_timer,
            idle_timer,
            shutdown_fut,
            force_close_fut,
            _disconnect_guard: disconnect_guard,
            closed: false,
        }
    }
}

impl HttpBody for SseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.closed {
            return Poll::Ready(None);
        }

        if let Some(shutdown) = this.shutdown_fut.as_mut()
            && shutdown.as_mut().poll(cx).is_ready()
        {
            *this.closed = true;
            this.source.close();
            return Poll::Ready(None);
        }

        if let Some(force_close) = this.force_close_fut.as_mut()
            && force_close.as_mut().poll(cx).is_ready()
        {
            *this.closed = true;
            this.source.close();
            return Poll::Ready(None);
        }

        match this.source.poll_next_bytes(cx) {
            Poll::Ready(Some(bytes)) => {
                if let Some(timeout) = *this.idle_timeout {
                    this.idle_timer.as_mut().reset_in_place(timeout);
                }
                if let Some(interval) = *this.heartbeat_interval {
                    this.heartbeat_timer.as_mut().reset_in_place(interval);
                }
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
            Poll::Ready(None) => {
                *this.closed = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }

        if this.idle_timer.as_mut().poll_elapsed(cx).is_ready() {
            *this.closed = true;
            this.source.close();
            return Poll::Ready(None);
        }

        if this.heartbeat_timer.as_mut().poll_elapsed(cx).is_ready() {
            if let Some(interval) = *this.heartbeat_interval {
                this.heartbeat_timer.as_mut().reset_in_place(interval);
            }
            return Poll::Ready(Some(Ok(Frame::data(this.heartbeat_bytes.clone()))));
        }

        Poll::Pending
    }
}

fn build_sse_response(body: SseBody) -> Response {
    let mut response = Response::new(Body::new(body));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static(HEADER_X_ACCEL_BUFFERING),
        HeaderValue::from_static("no"),
    );
    response
}

/// Spawns a request-scoped SSE producer task propagating the current [`tracing::Span`], returning
/// a streaming HTTP [`Response`].
///
/// - Enforces an explicit bounded queue (`config.capacity >= 1`) and [`SseBackpressure`].
/// - Dropping the returned response body (even before reading to EOF) immediately drops the
///   channel receiver and cancels the [`CancellationToken`] passed to `producer`.
/// - Reuses inline pinned heartbeat/idle timers in place (zero per-frame heap allocations).
#[must_use]
pub fn spawn_sse_response<F, Fut>(config: SseConfig, producer: F) -> Response
where
    F: FnOnce(SseSender, CancellationToken) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let capacity = config.effective_capacity();
    let (tx, rx) = mpsc::channel(capacity);
    let disconnect = CancellationToken::new();
    let disconnect_guard = disconnect.drop_guard();
    let force_close = CancellationToken::new();

    let sender = SseSender {
        tx,
        backpressure: config.backpressure,
        capacity,
        dropped: Arc::new(AtomicU64::new(0)),
        force_close: force_close.clone(),
    };

    let producer_cancel = disconnect.clone();
    let shutdown_cancel = config.shutdown.clone();
    let _task = tokio::spawn(
        async move {
            if let Some(shutdown) = shutdown_cancel {
                let cancel_on_shutdown = producer_cancel.clone();
                let mut producer_fut = Box::pin(producer(sender, producer_cancel));
                tokio::select! {
                    () = &mut producer_fut => {}
                    () = shutdown.cancelled() => {
                        cancel_on_shutdown.cancel();
                        producer_fut.await;
                    }
                }
            } else {
                producer(sender, producer_cancel).await;
            }
        }
        .instrument(tracing::Span::current()),
    );

    let body = SseBody::new(
        SseSource::DirectFrames(rx),
        &config,
        Some(force_close),
        Some(disconnect_guard),
    );
    build_sse_response(body)
}

enum SequencedRx {
    Encoded(mpsc::Receiver<Bytes>),
    Frames(mpsc::Receiver<SequencedSseFrame>),
}

/// Subscriber handle decoupled from background producers for [`spawn_sequenced_sse_response`].
pub struct SequencedSseSubscription {
    rx: SequencedRx,
    force_close: Option<CancellationToken>,
    subscriber_disconnect: Option<CancellationToken>,
}

impl fmt::Debug for SequencedSseSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SequencedSseSubscription")
            .field("has_force_close", &self.force_close.is_some())
            .field(
                "has_subscriber_disconnect",
                &self.subscriber_disconnect.is_some(),
            )
            .finish()
    }
}

impl SequencedSseSubscription {
    /// Wraps an externally created bounded `mpsc::Receiver<SequencedSseFrame>`.
    #[must_use]
    pub const fn from_receiver(rx: mpsc::Receiver<SequencedSseFrame>) -> Self {
        Self {
            rx: SequencedRx::Frames(rx),
            force_close: None,
            subscriber_disconnect: None,
        }
    }

    /// Attaches a subscriber-only disconnect token cancelled when this HTTP response body drops.
    ///
    /// Never pass a shared background producer token here if the producer must outlive individual
    /// subscribers.
    #[must_use]
    pub fn with_subscriber_disconnect(mut self, token: CancellationToken) -> Self {
        self.subscriber_disconnect = Some(token);
        self
    }
}

struct HubSubscriber {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    backpressure: SseBackpressure,
    force_close: CancellationToken,
}

struct ReplayEntry {
    seq: u64,
    encoded: Bytes,
}

struct HubState {
    next_seq: u64,
    next_sub_id: u64,
    replay_capacity: usize,
    replay: VecDeque<ReplayEntry>,
    subscribers: Vec<HubSubscriber>,
    closed: bool,
}

/// Zero-copy, decoupled, bounded fan-out hub separating a long-lived background SSE producer from
/// transient HTTP subscribers.
///
/// Each published SSE frame is encoded **once** into a shared [`Bytes`] buffer before fanning out
/// via O(1) refcount-only `Bytes::clone()` to all `N` subscribers. Slow subscribers are isolated
/// via non-blocking `try_send` and never block `publish()` or healthy fast consumers.
#[derive(Clone)]
pub struct SequencedSseHub {
    state: Arc<Mutex<HubState>>,
    dropped: Arc<AtomicU64>,
}

impl fmt::Debug for SequencedSseHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SequencedSseHub")
            .field("last_seq", &self.last_seq())
            .field("subscriber_count", &self.subscriber_count())
            .field("dropped", &self.dropped_count())
            .finish()
    }
}

impl SequencedSseHub {
    /// Creates a new [`SequencedSseHub`] retaining up to `replay_capacity` pre-encoded frames for
    /// `Last-Event-ID` catch-up (pass `0` to disable replay buffering).
    #[must_use]
    pub fn new(replay_capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(HubState {
                next_seq: 0,
                next_sub_id: 0,
                replay_capacity,
                replay: VecDeque::with_capacity(replay_capacity.min(1024)),
                subscribers: Vec::new(),
                closed: false,
            })),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Subscribes a new bounded HTTP consumer, optionally replaying cached pre-encoded frames with
    /// `entry.seq > last_event_id` via zero-copy [`Bytes::clone`].
    #[must_use]
    pub fn subscribe(
        &self,
        last_event_id: Option<u64>,
        config: &SseConfig,
    ) -> SequencedSseSubscription {
        let capacity = config.effective_capacity();
        let (tx, rx) = mpsc::channel(capacity);
        let force_close = CancellationToken::new();

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            drop(tx);
            return SequencedSseSubscription {
                rx: SequencedRx::Encoded(rx),
                force_close: Some(force_close),
                subscriber_disconnect: None,
            };
        }

        if let Some(after_seq) = last_event_id {
            for entry in guard.replay.iter().filter(|e| e.seq > after_seq) {
                match tx.try_send(entry.encoded.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        match config.backpressure {
                            SseBackpressure::DisconnectSlowSubscriber => {
                                force_close.cancel();
                                return SequencedSseSubscription {
                                    rx: SequencedRx::Encoded(rx),
                                    force_close: Some(force_close),
                                    subscriber_disconnect: None,
                                };
                            }
                            SseBackpressure::DropNewest | SseBackpressure::Block => {
                                self.dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        }

        guard.next_sub_id = guard.next_sub_id.saturating_add(1);
        let id = guard.next_sub_id;
        guard.subscribers.push(HubSubscriber {
            id,
            tx,
            backpressure: config.backpressure,
            force_close: force_close.clone(),
        });

        SequencedSseSubscription {
            rx: SequencedRx::Encoded(rx),
            force_close: Some(force_close),
            subscriber_disconnect: None,
        }
    }

    /// Publishes a sequenced frame non-blockingly to all active subscribers, encoding the SSE wire
    /// payload **once** into shared [`Bytes`] before fanning out to `N` subscribers.
    ///
    /// Disconnected subscribers are pruned automatically. Slow subscribers are isolated according
    /// to their [`SseBackpressure`] policy and never block `publish()` or healthy fast consumers.
    pub fn publish(&self, event: Option<&str>, data: impl Into<String>) -> u64 {
        let data = data.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return guard.next_seq;
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        let encoded = encode_sequenced_bytes(seq, event, data);
        Self::record_replay(&mut guard, seq, encoded.clone());

        let dropped = &self.dropped;
        guard
            .subscribers
            .retain(|sub| match sub.tx.try_send(encoded.clone()) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
                Err(mpsc::error::TrySendError::Full(_)) => match sub.backpressure {
                    SseBackpressure::DisconnectSlowSubscriber => {
                        sub.force_close.cancel();
                        false
                    }
                    SseBackpressure::DropNewest | SseBackpressure::Block => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        true
                    }
                },
            });
        seq
    }

    /// Publishes a JSON-encoded sequenced frame non-blockingly.
    pub fn publish_json<T: Serialize>(
        &self,
        event: Option<&str>,
        payload: &T,
    ) -> Result<u64, serde_json::Error> {
        let data = serde_json::to_string(payload)?;
        Ok(self.publish(event, data))
    }

    /// Publishes a sequenced frame asynchronously, encoding **once** into shared [`Bytes`] and
    /// honoring [`SseBackpressure::Block`] without holding any lock across `.await`.
    pub async fn publish_async(&self, event: Option<&str>, data: impl Into<String>) -> u64 {
        let data = data.into();
        let (seq, encoded, targets) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.closed {
                return guard.next_seq;
            }
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            let encoded = encode_sequenced_bytes(seq, event, data);
            Self::record_replay(&mut guard, seq, encoded.clone());
            let targets: Vec<(u64, mpsc::Sender<Bytes>, SseBackpressure, CancellationToken)> =
                guard
                    .subscribers
                    .iter()
                    .map(|s| (s.id, s.tx.clone(), s.backpressure, s.force_close.clone()))
                    .collect();
            (seq, encoded, targets)
        };

        let mut dead_ids = Vec::new();
        for (id, tx, backpressure, force_close) in targets {
            match backpressure {
                SseBackpressure::Block => {
                    if tx.send(encoded.clone()).await.is_err() {
                        dead_ids.push(id);
                    }
                }
                SseBackpressure::DropNewest => match tx.try_send(encoded.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => dead_ids.push(id),
                },
                SseBackpressure::DisconnectSlowSubscriber => match tx.try_send(encoded.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        force_close.cancel();
                        dead_ids.push(id);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => dead_ids.push(id),
                },
            }
        }

        if !dead_ids.is_empty() {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.subscribers.retain(|s| !dead_ids.contains(&s.id));
        }

        seq
    }

    /// Closes the hub and drops all subscriber senders so active HTTP streams terminate cleanly.
    pub fn close(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.subscribers.clear();
    }

    /// Returns the count of currently connected (non-closed) subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.subscribers.retain(|s| !s.tx.is_closed());
        guard.subscribers.len()
    }

    /// Returns the highest sequence number published so far (`0` if none).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_seq
    }

    /// Returns the total number of frames dropped due to full subscriber queues.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn record_replay(state: &mut HubState, seq: u64, encoded: Bytes) {
        if state.replay_capacity == 0 {
            return;
        }
        while state.replay.len() >= state.replay_capacity {
            state.replay.pop_front();
        }
        state.replay.push_back(ReplayEntry { seq, encoded });
    }
}

fn encode_sequenced_bytes(seq: u64, event: Option<&str>, data: String) -> Bytes {
    let frame = SseFrame {
        id: Some(seq.to_string()),
        event: event.map(str::to_owned),
        data,
        retry_ms: None,
    };
    Bytes::from(frame.encode())
}

/// Returns a streaming HTTP [`Response`] consuming a decoupled [`SequencedSseSubscription`].
///
/// Each frame emits `id: <seq>` alongside optional `event:` and `data:`. Dropping this HTTP
/// response body (even before EOF) drops only the subscriber's bounded receiver and never cancels
/// or terminates the background producer feeding [`SequencedSseHub`].
#[must_use]
pub fn spawn_sequenced_sse_response(
    config: SseConfig,
    subscription: SequencedSseSubscription,
) -> Response {
    let disconnect_guard = subscription
        .subscriber_disconnect
        .as_ref()
        .map(CancellationToken::drop_guard);
    let source = match subscription.rx {
        SequencedRx::Encoded(rx) => SseSource::EncodedBytes(rx),
        SequencedRx::Frames(rx) => SseSource::SequencedFrames(rx),
    };
    let body = SseBody::new(source, &config, subscription.force_close, disconnect_guard);
    build_sse_response(body)
}

#[cfg(test)]
#[path = "sse_tests.rs"]
mod tests;
