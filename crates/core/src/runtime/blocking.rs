//! Bounded blocking-work executor ([`BlockingExecutor`]).
//!
//! # Cooperative cancellation & permit ownership
//!
//! Dropping a [`BlockingExecutor::run`] / [`BlockingExecutor::try_run`] future or exceeding its
//! deadline does **not** forcibly kill the OS thread executing the blocking closure. Instead:
//!
//! 1. An internal [`crate::runtime::cancel::CancelOnDrop`] guard immediately flips the closure's
//!    [`CancellationToken`], causing [`BlockingContext::checkpoint`] to return
//!    `Err(CancelledError)` so the closure can exit promptly.
//! 2. The [`OwnedSemaphorePermit`] is moved **into** the `spawn_blocking` closure and is only
//!    released when that closure actually returns or unwinds from a panic—preventing permit
//!    leakage or concurrency over-subscription while a slow blocking closure winds down.
//! 3. Both the caller's current [`tracing::Dispatch`] and [`tracing::Span`] are propagated
//!    onto the blocking thread automatically.
//!
//! # Examples
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use svrkit_core::runtime::BlockingExecutor;
//!
//! let executor = BlockingExecutor::new(2);
//! let sum = executor
//!     .run(|ctx| {
//!         let mut acc = 0_u64;
//!         for i in 0..100 {
//!             ctx.checkpoint()?;
//!             acc += i;
//!         }
//!         Ok::<u64, svrkit_core::runtime::CancelledError>(acc)
//!     })
//!     .await??;
//!
//! assert_eq!(sum, 4950);
//! assert_eq!(executor.available_permits(), 2);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::time::Instant;

use crate::config::{ConfigIssues, ValidateConfig};
use crate::runtime::cancel::{CancellationToken, CancelledError};
use crate::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError};

/// Default maximum concurrent blocking tasks permitted by [`BlockingExecutorConfig::default`].
pub const DEFAULT_BLOCKING_MAX_CONCURRENCY: usize = 16;

/// Flat dual-class configuration for [`BlockingExecutor`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingExecutorConfig {
    /// Maximum concurrent blocking closures allowed simultaneously (clamped to `1..=Semaphore::MAX_PERMITS`).
    pub max_concurrency: usize,
    /// Optional default permit-queue wait timeout for [`BlockingExecutor::run`].
    pub default_acquire_timeout: Option<Duration>,
}

impl Default for BlockingExecutorConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_BLOCKING_MAX_CONCURRENCY,
            default_acquire_timeout: None,
        }
    }
}

impl ValidateConfig for BlockingExecutorConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.max_concurrency == 0 || self.max_concurrency > Semaphore::MAX_PERMITS {
            issues.push(
                "blocking.max_concurrency",
                "must be at least 1 and within semaphore permit bounds",
            );
        }
        if let Some(timeout) = self.default_acquire_timeout
            && timeout.is_zero()
        {
            issues.push(
                "blocking.default_acquire_timeout",
                "must be greater than zero when set",
            );
        }
    }
}

impl BlockingExecutorConfig {
    /// Creates a [`BlockingExecutorConfig`] allowing `max_concurrency` simultaneous blocking tasks
    /// (clamped to `1..=Semaphore::MAX_PERMITS`).
    #[must_use]
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.clamp(1, Semaphore::MAX_PERMITS),
            default_acquire_timeout: None,
        }
    }

    /// Returns the effective clamped maximum concurrency limit (`>= 1`).
    #[must_use]
    pub fn effective_max_concurrency(&self) -> usize {
        self.max_concurrency.clamp(1, Semaphore::MAX_PERMITS)
    }
}

/// Per-invocation admission, cancellation, and deadline policy for [`BlockingExecutor::run_with`]
/// and [`BlockingExecutor::try_run_with`].
#[derive(Debug, Clone, Default)]
pub struct BlockingOptions {
    /// Optional caller-owned cancellation token observed both while queued and while running.
    pub cancel: Option<CancellationToken>,
    /// Maximum time to wait for a permit in the queue (overrides executor default when set).
    pub acquire_timeout: Option<Duration>,
    /// Optional end-to-end deadline covering queue wait plus blocking execution.
    pub deadline: Option<Duration>,
}

impl BlockingOptions {
    /// Creates default options with no extra cancel token or deadline.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds a caller [`CancellationToken`] to this invocation.
    #[must_use]
    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Sets the maximum permit queue wait duration.
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = Some(timeout);
        self
    }

    /// Sets an end-to-end deadline for queue admission and execution.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = Some(deadline);
        self
    }
}

/// Errors returned by [`BlockingExecutor::run`], [`BlockingExecutor::run_with`],
/// [`BlockingExecutor::try_run`], and [`BlockingExecutor::try_run_with`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockingError {
    #[error("blocking executor is saturated; no permits available")]
    PoolBusy,
    #[error("timed out after {timeout:?} waiting for blocking executor permit")]
    AcquireTimeout { timeout: Duration },
    #[error("blocking task exceeded deadline of {deadline:?}")]
    DeadlineExceeded { deadline: Duration },
    #[error("blocking task cancelled")]
    Cancelled,
    #[error("blocking executor is closed")]
    Closed,
    #[error("blocking task panicked")]
    Panicked,
}

impl SafeDiagnosticError for BlockingError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            // Rejected before any blocking closure started executing.
            Self::PoolBusy | Self::AcquireTimeout { .. } => RetryClass::Transient,
            // Deadline may elapse while the blocking closure is executing on its thread.
            Self::DeadlineExceeded { .. } => match phase {
                CommitPhase::BeforeCommit => RetryClass::Transient,
                CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
            },
            // Caller cancellation or task panic during commit leaves mutation outcome uncertain.
            Self::Cancelled | Self::Panicked => match phase {
                CommitPhase::BeforeCommit => RetryClass::Permanent,
                CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
            },
            // Closed executor rejects submissions prior to execution and cannot recover.
            Self::Closed => RetryClass::Permanent,
        }
    }
}

impl From<BlockingError> for ApplicationError {
    fn from(err: BlockingError) -> Self {
        match err {
            BlockingError::PoolBusy | BlockingError::AcquireTimeout { .. } => Self::unavailable(
                "BLOCKING_EXECUTOR_BUSY",
                "Blocking executor capacity temporarily exhausted",
            )
            .with_diagnostic_source(err),
            BlockingError::DeadlineExceeded { .. } => {
                Self::gateway_timeout("BLOCKING_TASK_TIMEOUT", "Blocking task exceeded deadline")
                    .with_diagnostic_source(err)
            }
            BlockingError::Cancelled | BlockingError::Closed | BlockingError::Panicked => {
                Self::internal_with_diagnostic(err)
            }
        }
    }
}

/// Error returned when [`BlockingExecutor::drain`] times out before all in-flight blocking
/// closures finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("blocking executor drain timed out after {timeout:?} with {in_flight} in-flight task(s)")]
pub struct BlockingDrainTimeout {
    timeout: Duration,
    in_flight: usize,
}

impl BlockingDrainTimeout {
    /// Configured drain timeout budget that elapsed.
    #[must_use]
    pub const fn timeout(self) -> Duration {
        self.timeout
    }

    /// Number of blocking closures still running when the drain budget expired.
    #[must_use]
    pub const fn in_flight(self) -> usize {
        self.in_flight
    }
}

/// Cooperative cancellation and deadline handle passed into blocking closures.
#[derive(Debug, Clone)]
pub struct BlockingContext {
    cancel: CancellationToken,
    caller_cancel: Option<CancellationToken>,
    deadline_at: Option<Instant>,
}

impl BlockingContext {
    /// Returns the per-task [`CancellationToken`].
    #[must_use]
    pub const fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Returns `true` if cancellation was signalled or the task's deadline has elapsed.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        if self.cancel.is_cancelled() {
            return true;
        }
        if self
            .caller_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.cancel.cancel();
            return true;
        }
        if self
            .deadline_at
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.cancel.cancel();
            return true;
        }
        false
    }

    /// Cooperative cancellation checkpoint returning `Err(CancelledError)` once cancelled
    /// or past deadline.
    pub fn checkpoint(&self) -> Result<(), CancelledError> {
        if self.is_cancelled() {
            Err(CancelledError)
        } else {
            Ok(())
        }
    }

    /// Returns remaining time before the task's deadline, or `None` if no deadline was set.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline_at
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }
}

/// Point-in-time queue wait and concurrency statistics for [`BlockingExecutor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockingExecutorStats {
    pub max_concurrency: usize,
    pub available_permits: usize,
    pub in_flight: usize,
    pub queued: usize,
    pub admitted_total: u64,
    pub rejected_full_total: u64,
    pub acquire_timeouts_total: u64,
    pub deadline_exceeded_total: u64,
    pub cancelled_total: u64,
    pub panicked_total: u64,
    pub queue_wait_samples: u64,
    pub queue_wait_micros_total: u64,
    pub queue_wait_micros_max: u64,
}

impl BlockingExecutorStats {
    /// Returns the mean permit queue wait time in microseconds (`0` when no samples exist).
    #[must_use]
    pub const fn avg_queue_wait_micros(&self) -> u64 {
        match self
            .queue_wait_micros_total
            .checked_div(self.queue_wait_samples)
        {
            Some(avg) => avg,
            None => 0,
        }
    }
}

#[derive(Default)]
struct BlockingMetrics {
    in_flight: AtomicUsize,
    queued: AtomicUsize,
    admitted_total: AtomicU64,
    rejected_full_total: AtomicU64,
    acquire_timeouts_total: AtomicU64,
    deadline_exceeded_total: AtomicU64,
    cancelled_total: AtomicU64,
    panicked_total: AtomicU64,
    queue_wait_samples: AtomicU64,
    queue_wait_micros_total: AtomicU64,
    queue_wait_micros_max: AtomicU64,
}

impl BlockingMetrics {
    fn record_queue_wait(&self, micros: u64) {
        self.queue_wait_samples.fetch_add(1, Ordering::Relaxed);
        self.queue_wait_micros_total
            .fetch_add(micros, Ordering::Relaxed);
        self.queue_wait_micros_max
            .fetch_max(micros, Ordering::Relaxed);
    }
}

struct AtomicCounterGuard {
    counter: Arc<BlockingMetrics>,
    is_in_flight: bool,
}

impl AtomicCounterGuard {
    fn enter_queued(counter: Arc<BlockingMetrics>) -> Self {
        counter.queued.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            is_in_flight: false,
        }
    }

    fn enter_in_flight(counter: Arc<BlockingMetrics>) -> Self {
        counter.in_flight.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            is_in_flight: true,
        }
    }
}

impl Drop for AtomicCounterGuard {
    fn drop(&mut self) {
        if self.is_in_flight {
            if std::thread::panicking() {
                self.counter.panicked_total.fetch_add(1, Ordering::Relaxed);
            }
            self.counter.in_flight.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.counter.queued.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Bounded bulkhead for offloading CPU-intensive or blocking closures onto Tokio's blocking pool.
#[derive(Clone)]
pub struct BlockingExecutor {
    permits: Arc<Semaphore>,
    metrics: Arc<BlockingMetrics>,
    draining: Arc<AtomicBool>,
    max_concurrency: usize,
    default_acquire_timeout: Option<Duration>,
}

impl fmt::Debug for BlockingExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingExecutor")
            .field("max_concurrency", &self.max_concurrency)
            .field("available_permits", &self.permits.available_permits())
            .field("default_acquire_timeout", &self.default_acquire_timeout)
            .finish()
    }
}

impl BlockingExecutor {
    /// Creates a [`BlockingExecutor`] permitting up to `max_concurrency` concurrent blocking closures.
    #[must_use]
    pub fn new(max_concurrency: usize) -> Self {
        Self::with_config(BlockingExecutorConfig::new(max_concurrency))
    }

    /// Creates a [`BlockingExecutor`] from an explicit [`BlockingExecutorConfig`].
    #[must_use]
    pub fn with_config(config: BlockingExecutorConfig) -> Self {
        let max_concurrency = config.max_concurrency.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            permits: Arc::new(Semaphore::new(max_concurrency)),
            metrics: Arc::new(BlockingMetrics::default()),
            draining: Arc::new(AtomicBool::new(false)),
            max_concurrency,
            default_acquire_timeout: config.default_acquire_timeout,
        }
    }

    /// Returns the configured maximum concurrency limit.
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Returns the number of immediately available concurrency permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    /// Captures a lock-free statistics snapshot including queue wait latencies.
    #[must_use]
    pub fn stats(&self) -> BlockingExecutorStats {
        BlockingExecutorStats {
            max_concurrency: self.max_concurrency,
            available_permits: self.permits.available_permits(),
            in_flight: self.metrics.in_flight.load(Ordering::Acquire),
            queued: self.metrics.queued.load(Ordering::Acquire),
            admitted_total: self.metrics.admitted_total.load(Ordering::Relaxed),
            rejected_full_total: self.metrics.rejected_full_total.load(Ordering::Relaxed),
            acquire_timeouts_total: self.metrics.acquire_timeouts_total.load(Ordering::Relaxed),
            deadline_exceeded_total: self.metrics.deadline_exceeded_total.load(Ordering::Relaxed),
            cancelled_total: self.metrics.cancelled_total.load(Ordering::Relaxed),
            panicked_total: self.metrics.panicked_total.load(Ordering::Relaxed),
            queue_wait_samples: self.metrics.queue_wait_samples.load(Ordering::Relaxed),
            queue_wait_micros_total: self.metrics.queue_wait_micros_total.load(Ordering::Relaxed),
            queue_wait_micros_max: self.metrics.queue_wait_micros_max.load(Ordering::Relaxed),
        }
    }

    /// Closes the executor, rejecting new and queued admissions with [`BlockingError::Closed`].
    pub fn close(&self) {
        self.draining.store(true, Ordering::Release);
        self.permits.close();
    }

    /// Stops accepting new submissions and waits up to `timeout` for all currently in-flight
    /// blocking closures to finish and release their permits, then closes the executor.
    pub async fn drain(&self, timeout: Duration) -> Result<(), BlockingDrainTimeout> {
        self.draining.store(true, Ordering::Release);
        let max_permits = u32::try_from(self.max_concurrency).unwrap_or(u32::MAX);
        let wait = crate::runtime::clamp_timer_duration(timeout);
        let outcome = tokio::time::timeout(wait, self.permits.acquire_many(max_permits)).await;
        match outcome {
            Ok(Ok(all_permits)) => {
                drop(all_permits);
                self.permits.close();
                Ok(())
            }
            Ok(Err(_)) => {
                // Already closed: confirm no in-flight tasks remain.
                let in_flight = self.metrics.in_flight.load(Ordering::Acquire);
                if in_flight == 0 {
                    Ok(())
                } else {
                    Err(BlockingDrainTimeout { timeout, in_flight })
                }
            }
            Err(_) => {
                self.permits.close();
                Err(BlockingDrainTimeout {
                    timeout,
                    in_flight: self.metrics.in_flight.load(Ordering::Acquire),
                })
            }
        }
    }

    /// Runs `work` on Tokio's blocking pool using the executor's default admission settings.
    pub async fn run<F, T>(&self, work: F) -> Result<T, BlockingError>
    where
        F: FnOnce(&BlockingContext) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.run_with(BlockingOptions::default(), work).await
    }

    /// Runs `work` on Tokio's blocking pool with explicit cancellation, queue timeout, and deadline.
    pub async fn run_with<F, T>(
        &self,
        options: BlockingOptions,
        work: F,
    ) -> Result<T, BlockingError>
    where
        F: FnOnce(&BlockingContext) -> T + Send + 'static,
        T: Send + 'static,
    {
        if self.draining.load(Ordering::Acquire) {
            return Err(BlockingError::Closed);
        }
        if options
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
            return Err(BlockingError::Cancelled);
        }

        let now = Instant::now();
        let deadline_at = options
            .deadline
            .map(|d| crate::runtime::checked_deadline(now, d));
        let acquire_timeout = options.acquire_timeout.or(self.default_acquire_timeout);

        let permit = self
            .acquire_permit(
                now,
                acquire_timeout,
                options.deadline,
                deadline_at,
                options.cancel.as_ref(),
            )
            .await?;

        self.execute_with_permit(permit, options.deadline, deadline_at, options.cancel, work)
            .await
    }

    /// Attempts to run `work` immediately without waiting in the permit queue.
    ///
    /// Returns [`BlockingError::PoolBusy`] immediately if all permits are currently occupied.
    pub async fn try_run<F, T>(&self, work: F) -> Result<T, BlockingError>
    where
        F: FnOnce(&BlockingContext) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.try_run_with(BlockingOptions::default(), work).await
    }

    /// Non-blocking admission variant of [`Self::run_with`].
    pub async fn try_run_with<F, T>(
        &self,
        options: BlockingOptions,
        work: F,
    ) -> Result<T, BlockingError>
    where
        F: FnOnce(&BlockingContext) -> T + Send + 'static,
        T: Send + 'static,
    {
        if self.draining.load(Ordering::Acquire) {
            return Err(BlockingError::Closed);
        }
        if options
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
            return Err(BlockingError::Cancelled);
        }

        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => {
                self.metrics.record_queue_wait(0);
                permit
            }
            Err(TryAcquireError::NoPermits) => {
                self.metrics
                    .rejected_full_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(BlockingError::PoolBusy);
            }
            Err(TryAcquireError::Closed) => return Err(BlockingError::Closed),
        };

        let deadline_at = options
            .deadline
            .map(|d| crate::runtime::checked_deadline(Instant::now(), d));
        self.execute_with_permit(permit, options.deadline, deadline_at, options.cancel, work)
            .await
    }

    async fn acquire_permit(
        &self,
        started: Instant,
        acquire_timeout: Option<Duration>,
        deadline: Option<Duration>,
        deadline_at: Option<Instant>,
        caller_cancel: Option<&CancellationToken>,
    ) -> Result<OwnedSemaphorePermit, BlockingError> {
        match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => {
                self.metrics.record_queue_wait(0);
                return Ok(permit);
            }
            Err(TryAcquireError::Closed) => return Err(BlockingError::Closed),
            Err(TryAcquireError::NoPermits) => {}
        }

        let _queued_guard = AtomicCounterGuard::enter_queued(Arc::clone(&self.metrics));
        let wait_deadline = match (acquire_timeout, deadline_at) {
            (Some(t), Some(dl)) => {
                let acq_dl = crate::runtime::checked_deadline(started, t);
                if dl <= acq_dl {
                    Some((dl, true))
                } else {
                    Some((acq_dl, false))
                }
            }
            (Some(t), None) => Some((crate::runtime::checked_deadline(started, t), false)),
            (None, Some(dl)) => Some((dl, true)),
            (None, None) => None,
        };

        let acquire_fut = Arc::clone(&self.permits).acquire_owned();
        let permit = match (wait_deadline, caller_cancel) {
            (Some((limit, is_overall_deadline)), Some(cancel)) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::Cancelled);
                    }
                    res = tokio::time::timeout_at(limit, acquire_fut) => {
                        self.handle_timed_acquire(res, is_overall_deadline, acquire_timeout, deadline)?
                    }
                }
            }
            (Some((limit, is_overall_deadline)), None) => {
                let res = tokio::time::timeout_at(limit, acquire_fut).await;
                self.handle_timed_acquire(res, is_overall_deadline, acquire_timeout, deadline)?
            }
            (None, Some(cancel)) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::Cancelled);
                    }
                    res = acquire_fut => res.map_err(|_| BlockingError::Closed)?,
                }
            }
            (None, None) => acquire_fut.await.map_err(|_| BlockingError::Closed)?,
        };

        let waited_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.metrics.record_queue_wait(waited_micros);
        Ok(permit)
    }

    fn handle_timed_acquire(
        &self,
        result: Result<
            Result<OwnedSemaphorePermit, tokio::sync::AcquireError>,
            tokio::time::error::Elapsed,
        >,
        is_overall_deadline: bool,
        acquire_timeout: Option<Duration>,
        deadline: Option<Duration>,
    ) -> Result<OwnedSemaphorePermit, BlockingError> {
        match result {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(BlockingError::Closed),
            Err(_) => {
                if is_overall_deadline {
                    self.metrics
                        .deadline_exceeded_total
                        .fetch_add(1, Ordering::Relaxed);
                    Err(BlockingError::DeadlineExceeded {
                        deadline: deadline.unwrap_or(Duration::ZERO),
                    })
                } else {
                    self.metrics
                        .acquire_timeouts_total
                        .fetch_add(1, Ordering::Relaxed);
                    Err(BlockingError::AcquireTimeout {
                        timeout: acquire_timeout.unwrap_or(Duration::ZERO),
                    })
                }
            }
        }
    }

    async fn execute_with_permit<F, T>(
        &self,
        permit: OwnedSemaphorePermit,
        deadline: Option<Duration>,
        deadline_at: Option<Instant>,
        caller_cancel: Option<CancellationToken>,
        work: F,
    ) -> Result<T, BlockingError>
    where
        F: FnOnce(&BlockingContext) -> T + Send + 'static,
        T: Send + 'static,
    {
        if caller_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
            return Err(BlockingError::Cancelled);
        }
        if deadline_at.is_some_and(|dl| Instant::now() >= dl) {
            self.metrics
                .deadline_exceeded_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(BlockingError::DeadlineExceeded {
                deadline: deadline.unwrap_or(Duration::ZERO),
            });
        }

        self.metrics.admitted_total.fetch_add(1, Ordering::Relaxed);

        let work_cancel = CancellationToken::new();
        // Dropping this future for any reason (caller cancel, select loss, deadline)
        // immediately signals the blocking closure via `work_cancel`, while the permit
        // stays owned by the blocking closure until it actually returns or unwinds.
        let cancel_guard = work_cancel.drop_guard();
        let control = BlockingContext {
            cancel: work_cancel,
            caller_cancel: caller_cancel.clone(),
            deadline_at,
        };

        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let span = tracing::Span::current();
        let in_flight_guard = AtomicCounterGuard::enter_in_flight(Arc::clone(&self.metrics));

        let mut join_handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _in_flight = in_flight_guard;
            tracing::dispatcher::with_default(&dispatch, || {
                let _entered = span.enter();
                work(&control)
            })
        });

        // Biased selection ensures elapsed deadlines and caller cancellation win cleanly even if
        // the blocking closure observed `BlockingContext::checkpoint()` and returned early.
        let join_result = match (deadline_at, caller_cancel) {
            (Some(dl), Some(cancel)) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::Cancelled);
                    }
                    () = tokio::time::sleep_until(dl) => {
                        self.metrics.deadline_exceeded_total.fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::DeadlineExceeded {
                            deadline: deadline.unwrap_or(Duration::ZERO),
                        });
                    }
                    joined = &mut join_handle => joined,
                }
            }
            (Some(dl), None) => {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(dl) => {
                        self.metrics
                            .deadline_exceeded_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::DeadlineExceeded {
                            deadline: deadline.unwrap_or(Duration::ZERO),
                        });
                    }
                    joined = &mut join_handle => joined,
                }
            }
            (None, Some(cancel)) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
                        return Err(BlockingError::Cancelled);
                    }
                    joined = &mut join_handle => joined,
                }
            }
            (None, None) => join_handle.await,
        };

        let _ = cancel_guard.disarm();
        match join_result {
            Ok(value) => Ok(value),
            Err(join_err) if join_err.is_panic() => Err(BlockingError::Panicked),
            Err(_) => {
                self.metrics.cancelled_total.fetch_add(1, Ordering::Relaxed);
                Err(BlockingError::Cancelled)
            }
        }
    }
}

#[cfg(test)]
#[path = "blocking_tests.rs"]
mod tests;
