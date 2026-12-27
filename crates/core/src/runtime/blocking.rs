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

use crate::runtime::cancel::{CancellationToken, CancelledError};

/// Configuration for [`BlockingExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingExecutorConfig {
    max_concurrency: usize,
    default_acquire_timeout: Option<Duration>,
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

    /// Overrides the maximum concurrent blocking closures allowed to execute simultaneously
    /// (clamped to `1..=Semaphore::MAX_PERMITS`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.clamp(1, Semaphore::MAX_PERMITS);
        self
    }

    /// Sets the default queue wait timeout for [`BlockingExecutor::run`].
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.default_acquire_timeout = Some(timeout);
        self
    }

    /// Sets the default queue wait timeout for [`BlockingExecutor::run`].
    #[must_use]
    pub const fn with_default_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.default_acquire_timeout = Some(timeout);
        self
    }

    /// Returns the configured maximum concurrency limit (`>= 1`).
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Returns the optional default permit-queue acquire timeout.
    #[must_use]
    pub const fn default_acquire_timeout(&self) -> Option<Duration> {
        self.default_acquire_timeout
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
mod tests {
    use std::sync::{Barrier as StdBarrier, Mutex};

    use tokio::sync::oneshot;
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    #[tokio::test]
    async fn dropping_run_notifies_checkpoint_and_retains_permit_until_closure_exits() {
        let executor = BlockingExecutor::new(1);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (observed_cancel_tx, observed_cancel_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (exited_tx, exited_rx) = oneshot::channel::<()>();

        let fut = executor.run(move |ctx| {
            let _ = started_tx.send(());
            // Spin-wait cooperatively on std::thread::yield_now until drop triggers checkpoint.
            while ctx.checkpoint().is_ok() {
                std::thread::yield_now();
            }
            let _ = observed_cancel_tx.send(());
            // Remain blocked until test verifies permit has NOT been released early.
            let _ = release_rx.recv();
            let _ = exited_tx.send(());
        });

        let mut fut = Box::pin(fut);
        // Poll the future until the blocking closure has started and holds the permit.
        tokio::select! {
            _ = &mut fut => panic!("blocking closure must still be running"),
            res = started_rx => res.expect("closure started"),
        }

        assert_eq!(executor.available_permits(), 0);
        assert_eq!(executor.stats().in_flight, 1);

        // Drop the caller future: CancelOnDrop must flip checkpoint immediately,
        // yet the permit must remain held until the real blocking closure exits.
        drop(fut);
        observed_cancel_rx
            .await
            .expect("blocking closure must observe checkpoint cancellation after drop");

        assert_eq!(
            executor.available_permits(),
            0,
            "permit must not be released while blocking closure is still running"
        );
        assert_eq!(executor.stats().in_flight, 1);
        assert_eq!(
            executor.try_run(|_| 42_usize).await,
            Err(BlockingError::PoolBusy),
            "must prevent concurrency over-subscription while dropped task winds down"
        );

        // Release the blocking closure and confirm permit + in_flight return cleanly (no thread leak).
        release_tx.send(()).expect("release blocking thread");
        exited_rx.await.expect("blocking closure exited");

        // Waiting on `run` synchronizes on semaphore permit release without busy spinning.
        assert_eq!(executor.run(|_| 99_usize).await, Ok(99));
        assert_eq!(executor.available_permits(), 1);
        assert_eq!(executor.stats().in_flight, 0);
    }

    #[tokio::test]
    async fn caller_cancel_during_execution_signals_checkpoint_and_prevents_oversubscription() {
        let executor = BlockingExecutor::new(1);
        let caller_cancel = CancellationToken::new();
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (observed_tx, observed_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (exited_tx, exited_rx) = oneshot::channel::<()>();

        let executor_c = executor.clone();
        let token_c = caller_cancel.clone();
        let task = tokio::spawn(async move {
            executor_c
                .run_with(BlockingOptions::new().with_cancel(token_c), move |ctx| {
                    let _ = started_tx.send(());
                    while ctx.checkpoint().is_ok() {
                        std::thread::yield_now();
                    }
                    let _ = observed_tx.send(());
                    let _ = release_rx.recv();
                    let _ = exited_tx.send(());
                })
                .await
        });

        started_rx.await.expect("closure started");
        caller_cancel.cancel();

        assert_eq!(task.await.expect("join"), Err(BlockingError::Cancelled));
        observed_rx
            .await
            .expect("closure observed cancellation checkpoint");

        // Permit must remain held while the blocking closure is still winding down.
        assert_eq!(executor.available_permits(), 0);
        assert_eq!(
            executor.try_run(|_| 1_u8).await,
            Err(BlockingError::PoolBusy)
        );

        release_tx.send(()).expect("release blocking closure");
        exited_rx.await.expect("blocking closure exited");

        assert_eq!(executor.run(|_| 2_u8).await, Ok(2));
        assert_eq!(executor.available_permits(), 1);
        assert_eq!(executor.stats().in_flight, 0);
        assert_eq!(executor.stats().cancelled_total, 1);
    }

    #[tokio::test]
    async fn panic_in_blocking_closure_releases_permit_and_reports_panicked() {
        let executor = BlockingExecutor::new(1);
        let err = executor
            .run(|_ctx| -> usize {
                panic!("blocking worker panic");
            })
            .await
            .expect_err("panic must surface as BlockingError::Panicked");

        assert_eq!(err, BlockingError::Panicked);
        assert_eq!(executor.available_permits(), 1);
        let stats = executor.stats();
        assert_eq!(stats.in_flight, 0);
        assert_eq!(stats.panicked_total, 1);

        // Executor remains healthy and usable after panic unwind.
        assert_eq!(executor.run(|_| 7_u32).await, Ok(7));
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_timeout_deadline_caller_cancel_and_queue_wait_stats() {
        let executor = BlockingExecutor::with_config(
            BlockingExecutorConfig::new(1).with_acquire_timeout(Duration::from_millis(50)),
        );
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let executor_holder = executor.clone();
        let holder = tokio::spawn(async move {
            executor_holder
                .run(move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    1_u8
                })
                .await
        });
        started_rx.await.expect("holder acquired permit");

        // 1. Default acquire_timeout fires after 50ms virtual time.
        let executor_t = executor.clone();
        let timeout_task = tokio::spawn(async move { executor_t.run(|_| 2_u8).await });
        while executor.stats().queued == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(50)).await;
        let timeout_err = timeout_task
            .await
            .expect("timeout task join")
            .expect_err("must time out waiting for permit");
        assert_eq!(
            timeout_err,
            BlockingError::AcquireTimeout {
                timeout: Duration::from_millis(50)
            }
        );

        // 2. Caller CancellationToken cancels a queued waiter cleanly.
        let caller_cancel = CancellationToken::new();
        let executor_c = executor.clone();
        let cc = caller_cancel.clone();
        let queued_task = tokio::spawn(async move {
            executor_c
                .run_with(
                    BlockingOptions::new()
                        .with_cancel(cc)
                        .with_acquire_timeout(Duration::from_secs(10)),
                    |_| 3_u8,
                )
                .await
        });
        while executor.stats().queued == 0 {
            tokio::task::yield_now().await;
        }
        caller_cancel.cancel();
        assert_eq!(
            queued_task.await.expect("join"),
            Err(BlockingError::Cancelled),
            "queued task must exit on caller cancel"
        );
        assert_eq!(executor.stats().queued, 0);

        // 3. Queued waiter succeeds once holder releases and records exact virtual queue wait.
        // Use a dedicated executor with no acquire_timeout so start_paused auto-advance does not
        // race with the blocking OS thread releasing the permit.
        let wait_executor = BlockingExecutor::new(1);
        let (h2_started_tx, h2_started_rx) = oneshot::channel::<()>();
        let (h2_release_tx, h2_release_rx) = std::sync::mpsc::channel::<()>();
        let we1 = wait_executor.clone();
        let holder2 = tokio::spawn(async move {
            we1.run(move |_| {
                let _ = h2_started_tx.send(());
                let _ = h2_release_rx.recv();
                1_u8
            })
            .await
        });
        h2_started_rx.await.expect("holder2 acquired permit");

        let we2 = wait_executor.clone();
        let waiter = tokio::spawn(async move { we2.run(|_| 4_u8).await });
        while wait_executor.stats().queued == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(25)).await;
        h2_release_tx.send(()).expect("release holder2");

        assert_eq!(holder2.await.expect("holder2 join"), Ok(1));
        assert_eq!(waiter.await.expect("waiter join"), Ok(4));

        let wait_stats = wait_executor.stats();
        assert_eq!(wait_stats.in_flight, 0);
        assert_eq!(wait_stats.queued, 0);
        assert_eq!(wait_stats.queue_wait_samples, 2);
        assert_eq!(wait_stats.queue_wait_micros_max, 25_000);
        assert_eq!(wait_stats.avg_queue_wait_micros(), 12_500);

        // Release first holder cleanly before checking stats.
        release_tx.send(()).expect("release holder");
        assert_eq!(holder.await.expect("holder join"), Ok(1));

        let stats = executor.stats();
        assert_eq!(stats.in_flight, 0);
        assert_eq!(stats.queued, 0);
        assert_eq!(stats.acquire_timeouts_total, 1);
        assert_eq!(stats.cancelled_total, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_exceeded_cancels_blocking_checkpoint_and_reclaims_permit() {
        let executor = BlockingExecutor::new(1);
        let (dl_started_tx, dl_started_rx) = oneshot::channel::<()>();
        let (dl_cancelled_tx, dl_cancelled_rx) = oneshot::channel::<()>();
        let executor_dl = executor.clone();
        let dl_task = tokio::spawn(async move {
            executor_dl
                .run_with(
                    BlockingOptions::new().with_deadline(Duration::from_millis(30)),
                    move |ctx| {
                        let _ = dl_started_tx.send(());
                        while ctx.checkpoint().is_ok() {
                            std::thread::yield_now();
                        }
                        let _ = dl_cancelled_tx.send(());
                    },
                )
                .await
        });
        dl_started_rx.await.expect("dl task started");
        tokio::time::advance(Duration::from_millis(30)).await;
        assert_eq!(
            dl_task.await.expect("dl join"),
            Err(BlockingError::DeadlineExceeded {
                deadline: Duration::from_millis(30)
            })
        );
        dl_cancelled_rx
            .await
            .expect("deadline expiry must signal blocking checkpoint");
        assert_eq!(executor.run(|_| 1_u8).await, Ok(1));
        assert_eq!(executor.available_permits(), 1);
        assert_eq!(executor.stats().in_flight, 0);
        assert_eq!(executor.stats().deadline_exceeded_total, 1);
    }

    #[tokio::test]
    async fn concurrency_limit_try_run_with_and_close_are_enforced() {
        let executor = BlockingExecutor::new(2);
        let barrier = Arc::new(StdBarrier::new(2));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        let mut tasks = Vec::new();
        for _ in 0..2 {
            let ex = executor.clone();
            let b = Arc::clone(&barrier);
            let rx = Arc::clone(&release_rx);
            tasks.push(tokio::spawn(async move {
                ex.run(move |_| {
                    b.wait();
                    let _ = rx.lock().expect("lock").recv();
                })
                .await
            }));
        }

        while executor.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(executor.try_run(|_| ()).await, Err(BlockingError::PoolBusy));

        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        assert_eq!(
            executor
                .try_run_with(BlockingOptions::new().with_cancel(pre_cancelled), |_| ())
                .await,
            Err(BlockingError::Cancelled)
        );

        // Release both blocking threads cleanly.
        release_tx.send(()).expect("release 1");
        release_tx.send(()).expect("release 2");
        for task in tasks {
            task.await.expect("join").expect("ok");
        }
        assert_eq!(executor.available_permits(), 2);

        executor.close();
        assert_eq!(executor.run(|_| ()).await, Err(BlockingError::Closed));
        assert_eq!(executor.try_run(|_| ()).await, Err(BlockingError::Closed));
    }

    #[derive(Default)]
    struct RecordingState {
        next_id: AtomicU64,
        spans: Mutex<Vec<(&'static Metadata<'static>, Id)>>,
        events_in_span: Mutex<Vec<(std::thread::ThreadId, Option<&'static str>, &'static str)>>,
        current_spans: Mutex<
            std::collections::HashMap<std::thread::ThreadId, Vec<(Id, &'static Metadata<'static>)>>,
        >,
    }

    #[derive(Clone, Default)]
    struct RecordingSubscriber(Arc<RecordingState>);

    impl Subscriber for RecordingSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &Attributes<'_>) -> Id {
            let raw = self.0.next_id.fetch_add(1, Ordering::AcqRel) + 1;
            let id = Id::from_u64(raw);
            self.0
                .spans
                .lock()
                .expect("lock")
                .push((span.metadata(), id.clone()));
            id
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let tid = std::thread::current().id();
            let active = self
                .0
                .current_spans
                .lock()
                .expect("lock")
                .get(&tid)
                .and_then(|stack| stack.last().map(|(_, meta)| meta.name()));
            self.0.events_in_span.lock().expect("lock").push((
                tid,
                active,
                event.metadata().name(),
            ));
        }

        fn enter(&self, span: &Id) {
            let meta = self
                .0
                .spans
                .lock()
                .expect("lock")
                .iter()
                .find(|(_, id)| id == span)
                .map(|(meta, _)| *meta);
            if let Some(meta) = meta {
                self.0
                    .current_spans
                    .lock()
                    .expect("lock")
                    .entry(std::thread::current().id())
                    .or_default()
                    .push((span.clone(), meta));
            }
        }

        fn exit(&self, _span: &Id) {
            let tid = std::thread::current().id();
            if let Some(stack) = self.0.current_spans.lock().expect("lock").get_mut(&tid) {
                stack.pop();
            }
        }

        fn current_span(&self) -> tracing_core::span::Current {
            let tid = std::thread::current().id();
            let guard = self.0.current_spans.lock().expect("lock");
            match guard.get(&tid).and_then(|stack| stack.last()) {
                Some((id, meta)) => tracing_core::span::Current::new(id.clone(), meta),
                None => tracing_core::span::Current::none(),
            }
        }
    }

    #[tokio::test]
    async fn propagates_tracing_dispatch_and_span_into_blocking_thread() {
        use tracing::Instrument as _;
        use tracing::instrument::WithSubscriber as _;

        let subscriber = RecordingSubscriber::default();
        let dispatch = tracing::Dispatch::new(subscriber.clone());
        let executor = BlockingExecutor::new(1);
        let caller_thread = std::thread::current().id();

        let blocking_thread = async {
            let span = tracing::info_span!("blocking_parent_span");
            executor
                .run(|_ctx| {
                    tracing::info!("inside_blocking_closure");
                    std::thread::current().id()
                })
                .instrument(span)
                .await
        }
        .with_subscriber(dispatch)
        .await
        .expect("blocking task succeeds");

        assert_ne!(
            caller_thread, blocking_thread,
            "work must execute on a blocking OS thread"
        );

        let events = subscriber.0.events_in_span.lock().expect("lock").clone();
        assert!(
            events
                .iter()
                .any(|(tid, span, _)| *tid == blocking_thread
                    && *span == Some("blocking_parent_span")),
            "expected event on blocking thread inside propagated `blocking_parent_span`, got {events:?}"
        );
    }

    #[tokio::test]
    async fn extreme_duration_max_deadlines_never_panic() {
        let executor = BlockingExecutor::new(1);
        let opts = BlockingOptions::new()
            .with_acquire_timeout(Duration::MAX)
            .with_deadline(Duration::MAX);
        let out = executor
            .run_with(opts.clone(), |ctx| {
                assert!(ctx.remaining().is_some());
                7_u32
            })
            .await
            .expect("extreme deadline must clamp cleanly without panic");
        assert_eq!(out, 7);

        let out_try = executor
            .try_run_with(opts, |_| 9_u32)
            .await
            .expect("try_run_with extreme deadline must clamp cleanly");
        assert_eq!(out_try, 9);
    }

    #[tokio::test]
    async fn drain_waits_for_in_flight_work_and_times_out_when_stuck() {
        let executor = BlockingExecutor::new(2);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let exec_c = executor.clone();
        let handle = tokio::spawn(async move {
            exec_c
                .run(move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    42_u32
                })
                .await
        });

        started_rx.await.expect("started");
        let exec_d = executor.clone();
        let drain_task = tokio::spawn(async move { exec_d.drain(Duration::from_secs(2)).await });
        tokio::task::yield_now().await;

        // New submissions rejected while draining.
        assert_eq!(executor.try_run(|_| 1_u8).await, Err(BlockingError::Closed));
        release_tx.send(()).expect("release");

        assert_eq!(handle.await.expect("join"), Ok(42));
        assert_eq!(drain_task.await.expect("drain join"), Ok(()));

        // Stuck worker times out drain cleanly.
        let stuck_exec = BlockingExecutor::new(1);
        let (s2_tx, s2_rx) = oneshot::channel::<()>();
        let (r2_tx, r2_rx) = std::sync::mpsc::channel::<()>();
        let se_c = stuck_exec.clone();
        let h2 = tokio::spawn(async move {
            se_c.run(move |_| {
                let _ = s2_tx.send(());
                let _ = r2_rx.recv();
            })
            .await
        });
        s2_rx.await.expect("started 2");
        let err = stuck_exec
            .drain(Duration::from_millis(20))
            .await
            .expect_err("must time out");
        assert_eq!(err.in_flight(), 1);
        assert_eq!(err.timeout(), Duration::from_millis(20));
        let _ = r2_tx.send(());
        let _ = h2.await;
    }
}
