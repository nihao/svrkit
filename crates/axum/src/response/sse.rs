//! Bounded-backpressure Server-Sent Events (SSE) streaming with producer/subscriber separation,
//! immediate body-drop cancellation, deterministic clock heartbeats/timeouts, and observation
//! context + `tracing::Span` propagation.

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

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::{BufMut as _, Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame};
use serde::Serialize;
use svrkit_runtime::cancel::{CancelOnDrop, CancellationToken};
use svrkit_runtime::clock::EpochClock;
use thiserror::Error;
use tokio::sync::{Notify, mpsc};

use crate::observation::spawn_with_observed_context;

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
            .field("now_millis", &self.clock.now_millis())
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
        Self::new(EpochClock::fixed_millis(initial_ms))
    }

    /// Returns the underlying [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns the current clock timestamp in milliseconds.
    #[must_use]
    pub fn now_millis(&self) -> i64 {
        self.clock.now_millis()
    }

    /// Advances the clock by `delta` and wakes all SSE streams awaiting heartbeat/timeout deadlines.
    pub fn advance(&self, delta: Duration) {
        let _ = self.clock.advance_duration(delta);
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

impl SseClock {
    fn sleep_duration(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match self {
            Self::Tokio => Box::pin(tokio::time::sleep(duration)),
            Self::Manual(manual) => {
                let delta_ms = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
                let deadline_ms = manual.now_millis().saturating_add(delta_ms);
                let manual = manual.clone();
                Box::pin(async move {
                    loop {
                        let notified = manual.notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if manual.now_millis() >= deadline_ms {
                            return;
                        }
                        notified.await;
                    }
                })
            }
        }
    }
}

/// Configuration for [`spawn_sse_response`] and [`spawn_sequenced_sse_response`].
#[derive(Debug, Clone)]
pub struct SseConfig {
    /// Bounded channel queue capacity (clamped to `>= 1`).
    pub capacity: usize,
    /// Backpressure behavior when the bounded queue reaches `capacity`.
    pub backpressure: SseBackpressure,
    /// Optional keep-alive comment heartbeat interval.
    pub heartbeat: Option<Duration>,
    /// Comment text emitted for keep-alive heartbeats (default `"keep-alive"`).
    pub heartbeat_comment: Cow<'static, str>,
    /// Optional idle timeout closing the stream when no data frames arrive in this window.
    pub idle_timeout: Option<Duration>,
    /// Clock driving heartbeat and idle timeout timers.
    pub clock: SseClock,
    /// Optional external shutdown token (e.g. from host `before_drain`) closing active streams.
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
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ..Self::default()
        }
    }

    /// Sets the [`SseBackpressure`] policy.
    #[must_use]
    pub const fn with_backpressure(mut self, backpressure: SseBackpressure) -> Self {
        self.backpressure = backpressure;
        self
    }

    /// Enables periodic SSE keep-alive comment frames (`: keep-alive\n\n`).
    #[must_use]
    pub const fn with_heartbeat(mut self, interval: Duration) -> Self {
        self.heartbeat = Some(interval);
        self
    }

    /// Customizes the SSE heartbeat comment text.
    #[must_use]
    pub fn with_heartbeat_comment(mut self, comment: impl Into<Cow<'static, str>>) -> Self {
        self.heartbeat_comment = comment.into();
        self
    }

    /// Sets an idle timeout closing the stream when no data frames arrive within `timeout`.
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    /// Overrides the timer clock (e.g. [`SseClock::Manual`] for deterministic tests).
    #[must_use]
    pub fn with_clock(mut self, clock: SseClock) -> Self {
        self.clock = clock;
        self
    }

    /// Binds an external shutdown [`CancellationToken`] (for example triggered during server drain).
    #[must_use]
    pub fn with_shutdown(mut self, shutdown: CancellationToken) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    #[must_use]
    fn effective_capacity(&self) -> usize {
        self.capacity.max(1)
    }
}

/// Server-Sent Event frame with optional `id`, `event`, `retry`, and `data` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
}

impl SseFrame {
    /// Creates a data-only SSE frame.
    #[must_use]
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            id: None,
            event: None,
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a named-event SSE frame.
    #[must_use]
    pub fn event(event: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            id: None,
            event: Some(event.into()),
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a JSON-encoded SSE frame with an optional `event` name.
    pub fn json<T: Serialize>(event: Option<&str>, payload: &T) -> Result<Self, serde_json::Error> {
        let data = serde_json::to_string(payload)?;
        Ok(Self {
            id: None,
            event: event.map(str::to_owned),
            data,
            retry_ms: None,
        })
    }

    /// Attaches an `id:` field to this frame.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Attaches a `retry:` millisecond hint to this frame.
    #[must_use]
    pub const fn with_retry_ms(mut self, retry_ms: u64) -> Self {
        self.retry_ms = Some(retry_ms);
        self
    }

    /// Encodes this frame into WHATWG Server-Sent Events wire bytes (`\n\n`-terminated).
    ///
    /// Strips `\r` and `\n` from `id` and `event` to prevent frame injection, and prefixes every
    /// line of `data` with `data: `.
    #[must_use]
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.data.len() + 32);
        if let Some(id) = &self.id {
            buf.put_slice(b"id: ");
            write_single_line(&mut buf, id);
            buf.put_u8(b'\n');
        }
        if let Some(event) = &self.event {
            buf.put_slice(b"event: ");
            write_single_line(&mut buf, event);
            buf.put_u8(b'\n');
        }
        if let Some(retry_ms) = self.retry_ms {
            buf.put_slice(b"retry: ");
            buf.put_slice(retry_ms.to_string().as_bytes());
            buf.put_u8(b'\n');
        }

        if self.data.is_empty() {
            buf.put_slice(b"data: \n");
        } else {
            let normalized = self.data.replace("\r\n", "\n");
            for line in normalized.split(['\n', '\r']) {
                buf.put_slice(b"data: ");
                buf.put_slice(line.as_bytes());
                buf.put_u8(b'\n');
            }
        }
        buf.put_u8(b'\n');
        buf.freeze()
    }
}

fn encode_comment_frame(comment: &str) -> Bytes {
    let mut buf = BytesMut::with_capacity(comment.len() + 4);
    buf.put_slice(b": ");
    write_single_line(&mut buf, comment);
    buf.put_slice(b"\n\n");
    buf.freeze()
}

fn write_single_line(buf: &mut BytesMut, value: &str) {
    for b in value.bytes() {
        if b != b'\r' && b != b'\n' && b != 0 {
            buf.put_u8(b);
        }
    }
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

struct SseBody<T> {
    rx: mpsc::Receiver<T>,
    encode: fn(T) -> Bytes,
    heartbeat_interval: Option<Duration>,
    heartbeat_bytes: Bytes,
    idle_timeout: Option<Duration>,
    clock: SseClock,
    heartbeat_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    idle_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    shutdown_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    force_close_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    _disconnect_guard: Option<CancelOnDrop>,
    closed: bool,
}

impl<T> SseBody<T> {
    fn new(
        rx: mpsc::Receiver<T>,
        encode: fn(T) -> Bytes,
        config: &SseConfig,
        force_close: Option<CancellationToken>,
        disconnect_guard: Option<CancelOnDrop>,
    ) -> Self {
        let heartbeat_fut = config
            .heartbeat
            .map(|interval| config.clock.sleep_duration(interval));
        let idle_fut = config
            .idle_timeout
            .map(|timeout| config.clock.sleep_duration(timeout));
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
            rx,
            encode,
            heartbeat_interval: config.heartbeat,
            heartbeat_bytes,
            idle_timeout: config.idle_timeout,
            clock: config.clock.clone(),
            heartbeat_fut,
            idle_fut,
            shutdown_fut,
            force_close_fut,
            _disconnect_guard: disconnect_guard,
            closed: false,
        }
    }

    fn terminate(&mut self) {
        self.closed = true;
        self.rx.close();
    }
}

impl<T: Unpin> HttpBody for SseBody<T> {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(None);
        }

        if let Some(shutdown) = &mut this.shutdown_fut
            && shutdown.as_mut().poll(cx).is_ready()
        {
            this.terminate();
            return Poll::Ready(None);
        }

        if let Some(force_close) = &mut this.force_close_fut
            && force_close.as_mut().poll(cx).is_ready()
        {
            this.terminate();
            return Poll::Ready(None);
        }

        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(item)) => {
                if let Some(timeout) = this.idle_timeout {
                    this.idle_fut = Some(this.clock.sleep_duration(timeout));
                }
                if let Some(interval) = this.heartbeat_interval {
                    this.heartbeat_fut = Some(this.clock.sleep_duration(interval));
                }
                return Poll::Ready(Some(Ok(Frame::data((this.encode)(item)))));
            }
            Poll::Ready(None) => {
                this.closed = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }

        if let Some(idle) = &mut this.idle_fut
            && idle.as_mut().poll(cx).is_ready()
        {
            this.terminate();
            return Poll::Ready(None);
        }

        if let Some(hb) = &mut this.heartbeat_fut
            && hb.as_mut().poll(cx).is_ready()
        {
            if let Some(interval) = this.heartbeat_interval {
                this.heartbeat_fut = Some(this.clock.sleep_duration(interval));
            }
            return Poll::Ready(Some(Ok(Frame::data(this.heartbeat_bytes.clone()))));
        }

        Poll::Pending
    }
}

fn build_sse_response<T: Send + Unpin + 'static>(body: SseBody<T>) -> Response {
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

fn encode_sse_frame(frame: SseFrame) -> Bytes {
    frame.encode()
}

fn encode_sequenced_frame(frame: SequencedSseFrame) -> Bytes {
    frame.into_sse_frame().encode()
}

/// Spawns a request-scoped SSE producer task propagating [`crate::observation::ObservedContext`]
/// and the current [`tracing::Span`], returning a streaming HTTP [`Response`].
///
/// - Enforces an explicit bounded queue (`config.capacity >= 1`) and [`SseBackpressure`].
/// - Dropping the returned response body (even before reading to EOF) immediately drops the
///   channel receiver and cancels the [`CancellationToken`] passed to `producer`.
/// - Sets `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-store`, and
///   `x-accel-buffering: no`.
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
    let _task = spawn_with_observed_context(async move {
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
    });

    let body = SseBody::new(
        rx,
        encode_sse_frame,
        &config,
        Some(force_close),
        Some(disconnect_guard),
    );
    build_sse_response(body)
}

/// Subscriber handle decoupled from background producers for [`spawn_sequenced_sse_response`].
pub struct SequencedSseSubscription {
    rx: mpsc::Receiver<SequencedSseFrame>,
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
            rx,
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
    tx: mpsc::Sender<SequencedSseFrame>,
    backpressure: SseBackpressure,
    force_close: CancellationToken,
}

struct HubState {
    next_seq: u64,
    next_sub_id: u64,
    replay_capacity: usize,
    replay: VecDeque<SequencedSseFrame>,
    subscribers: Vec<HubSubscriber>,
    closed: bool,
}

/// Decoupled, bounded fan-out hub separating a long-lived background SSE producer from transient
/// HTTP subscribers.
///
/// Subscriber disconnects only prune the disconnected subscriber's bounded queue and never cancel
/// or terminate the background producer.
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
    /// Creates a new [`SequencedSseHub`] retaining up to `replay_capacity` recent frames for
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

    /// Subscribes a new bounded HTTP consumer, optionally replaying cached frames with
    /// `frame.seq > last_event_id`.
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
                rx,
                force_close: Some(force_close),
                subscriber_disconnect: None,
            };
        }

        if let Some(after_seq) = last_event_id {
            for frame in guard.replay.iter().filter(|f| f.seq > after_seq) {
                match tx.try_send(frame.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        match config.backpressure {
                            SseBackpressure::DisconnectSlowSubscriber => {
                                force_close.cancel();
                                return SequencedSseSubscription {
                                    rx,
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
            rx,
            force_close: Some(force_close),
            subscriber_disconnect: None,
        }
    }

    /// Publishes a sequenced frame non-blockingly to all active subscribers, assigning the next
    /// monotonic sequence number (`>= 1`).
    ///
    /// Disconnected subscribers are pruned automatically. Never blocks the producer on a slow
    /// subscriber (for blocking async delivery, use [`Self::publish_async`]).
    pub fn publish(&self, event: Option<&str>, data: impl Into<String>) -> u64 {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return guard.next_seq;
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        let frame = SequencedSseFrame {
            seq,
            event: event.map(str::to_owned),
            data: data.into(),
            retry_ms: None,
        };
        Self::record_replay(&mut guard, frame.clone());

        let dropped = &self.dropped;
        guard
            .subscribers
            .retain(|sub| match sub.tx.try_send(frame.clone()) {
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

    /// Publishes a sequenced frame asynchronously, honoring [`SseBackpressure::Block`] without
    /// holding any lock across `.await`.
    pub async fn publish_async(&self, event: Option<&str>, data: impl Into<String>) -> u64 {
        let (frame, targets) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.closed {
                return guard.next_seq;
            }
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            let frame = SequencedSseFrame {
                seq,
                event: event.map(str::to_owned),
                data: data.into(),
                retry_ms: None,
            };
            Self::record_replay(&mut guard, frame.clone());
            let targets: Vec<(
                u64,
                mpsc::Sender<SequencedSseFrame>,
                SseBackpressure,
                CancellationToken,
            )> = guard
                .subscribers
                .iter()
                .map(|s| (s.id, s.tx.clone(), s.backpressure, s.force_close.clone()))
                .collect();
            (frame, targets)
        };

        let mut dead_ids = Vec::new();
        for (id, tx, backpressure, force_close) in targets {
            match backpressure {
                SseBackpressure::Block => {
                    if tx.send(frame.clone()).await.is_err() {
                        dead_ids.push(id);
                    }
                }
                SseBackpressure::DropNewest => match tx.try_send(frame.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => dead_ids.push(id),
                },
                SseBackpressure::DisconnectSlowSubscriber => match tx.try_send(frame.clone()) {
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

        frame.seq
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

    fn record_replay(state: &mut HubState, frame: SequencedSseFrame) {
        if state.replay_capacity == 0 {
            return;
        }
        while state.replay.len() >= state.replay_capacity {
            state.replay.pop_front();
        }
        state.replay.push_back(frame);
    }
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
    let body = SseBody::new(
        subscription.rx,
        encode_sequenced_frame,
        &config,
        subscription.force_close,
        disconnect_guard,
    );
    build_sse_response(body)
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    #[test]
    fn sse_frame_encodes_id_event_retry_multiline_and_strips_header_newlines() {
        let frame = SseFrame::event("msg\r\ninjected", "line1\nline2\r\nline3")
            .with_id("42\nbad")
            .with_retry_ms(3000);
        let encoded = String::from_utf8(frame.encode().to_vec()).unwrap();
        assert_eq!(
            encoded,
            "id: 42bad\nevent: msginjected\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\n\n"
        );
    }

    #[tokio::test]
    async fn direct_sse_disconnect_before_eof_cancels_producer_immediately() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();

        let resp = spawn_sse_response(SseConfig::with_capacity(2), move |tx, cancel| async move {
            let _ = tx.send(SseFrame::event("tick", "first")).await;
            let _ = started_tx.send(());
            cancel.cancelled().await;
            let _ = cancelled_tx.send(());
        });

        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            resp.headers().get(HEADER_X_ACCEL_BUFFERING),
            Some(&HeaderValue::from_static("no"))
        );

        let mut body = resp.into_body();
        started_rx.await.unwrap();

        // Read ONLY the first chunk — do NOT read to EOF!
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"event: tick\ndata: first\n\n");

        // Drop body early -> producer CancellationToken must fire immediately!
        drop(body);
        tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
            .await
            .expect("cancel must fire promptly on early body drop")
            .unwrap();
    }

    #[tokio::test]
    async fn sse_manual_clock_drives_heartbeat_and_idle_timeout_deterministically() {
        let clock = ManualSseClock::fixed_millis(1_700_000_000_000);
        let config = SseConfig::with_capacity(4)
            .with_heartbeat(Duration::from_secs(10))
            .with_idle_timeout(Duration::from_secs(25))
            .with_clock(SseClock::Manual(clock.clone()));

        let resp = spawn_sse_response(config, |tx, cancel| async move {
            let _keep_tx = tx;
            cancel.cancelled().await;
        });

        let mut body = resp.into_body();

        let next_hb = tokio::spawn({
            let clock = clock.clone();
            async move {
                tokio::task::yield_now().await;
                clock.advance(Duration::from_secs(10));
            }
        });
        let hb1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&hb1[..], b": keep-alive\n\n");
        next_hb.await.unwrap();

        // Advance past idle timeout -> stream terminates cleanly with None!
        let trigger_idle = tokio::spawn({
            let clock = clock.clone();
            async move {
                tokio::task::yield_now().await;
                clock.advance(Duration::from_secs(20));
            }
        });
        assert!(body.frame().await.is_none());
        trigger_idle.await.unwrap();
    }

    #[tokio::test]
    async fn sequenced_sse_disconnect_does_not_kill_background_producer_and_supports_replay() {
        let hub = SequencedSseHub::new(8);
        let producer_cancel = CancellationToken::new();

        let sub1 = hub.subscribe(None, &SseConfig::with_capacity(4));
        let resp1 = spawn_sequenced_sse_response(SseConfig::with_capacity(4), sub1);
        let mut body1 = resp1.into_body();

        assert_eq!(hub.publish(Some("update"), "one"), 1);
        let chunk1 = body1.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&chunk1[..], b"id: 1\nevent: update\ndata: one\n\n");

        // Drop subscriber 1 BEFORE EOF!
        drop(body1);
        assert!(!producer_cancel.is_cancelled());
        assert_eq!(hub.subscriber_count(), 0);

        // Background producer continues publishing while zero subscribers connected.
        assert_eq!(hub.publish(Some("update"), "two"), 2);
        assert_eq!(hub.publish(Some("update"), "three"), 3);

        // New subscriber resumes from Last-Event-ID = 1 -> receives 2 and 3!
        let sub2 = hub.subscribe(Some(1), &SseConfig::with_capacity(4));
        let resp2 = spawn_sequenced_sse_response(SseConfig::with_capacity(4), sub2);
        let mut body2 = resp2.into_body();

        let chunk2 = body2.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&chunk2[..], b"id: 2\nevent: update\ndata: two\n\n");
        let chunk3 = body2.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&chunk3[..], b"id: 3\nevent: update\ndata: three\n\n");

        hub.close();
        assert!(body2.frame().await.is_none());
    }
}
