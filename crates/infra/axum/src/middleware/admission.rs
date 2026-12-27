//! Concurrency admission budgets and bounded body reading.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::time::Instant;

const DEFAULT_MAX_WAITERS_MULTIPLIER: usize = 8;
const MIN_DEFAULT_MAX_WAITERS: usize = 16;
const MAX_DEFAULT_WAITERS: usize = 1024;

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

/// Bounded in-flight concurrency budget with a capped waiter queue.
#[derive(Clone, Debug)]
pub struct ConcurrencyBudget {
    slots: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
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
            max_waiters: bounded_waiters,
        }
    }

    /// Returns the number of currently available in-flight slots.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.slots.available_permits()
    }

    /// Attempts to immediately acquire an in-flight slot without queueing.
    pub fn try_acquire(&self) -> Result<AdmittedSlot, TryAcquireError> {
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .map(|permit| AdmittedSlot {
                permit: Arc::new(permit),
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
                permit: Arc::new(permit),
            }),
            Ok(Err(_)) => Err(BudgetAcquireError::Closed),
            Err(source) => Err(BudgetAcquireError::Timeout { timeout, source }),
        }
    }
}

/// Active concurrency permit released automatically via RAII `Drop`.
#[derive(Clone, Debug)]
pub struct AdmittedSlot {
    permit: Arc<OwnedSemaphorePermit>,
}

impl AdmittedSlot {
    /// Returns a shared handle to the underlying semaphore permit.
    #[must_use]
    pub fn permit(&self) -> Arc<OwnedSemaphorePermit> {
        Arc::clone(&self.permit)
    }
}

/// Errors returned by [`read_bounded_body`].
#[derive(Debug, thiserror::Error)]
pub enum BodyReadError {
    #[error("request body read exceeded server deadline")]
    Timeout(#[source] tokio::time::error::Elapsed),
    #[error("request body exceeded byte limit")]
    LengthLimit,
    #[error("failed to read request body")]
    InvalidBody(#[source] axum::Error),
}

/// Returns `true` if any error in `error`'s `.source()` chain is an
/// [`http_body_util::LengthLimitError`].
#[must_use]
pub fn is_length_limit_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if err.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        current = err.source();
    }
    false
}

/// Reads an HTTP body up to `limit` bytes before `deadline`.
pub async fn read_bounded_body(
    body: Body,
    limit: usize,
    deadline: Instant,
) -> Result<Bytes, BodyReadError> {
    tokio::time::timeout_at(deadline, to_bytes(body, limit))
        .await
        .map_err(BodyReadError::Timeout)?
        .map_err(|err| {
            if is_length_limit_error(&err) {
                BodyReadError::LengthLimit
            } else {
                BodyReadError::InvalidBody(err)
            }
        })
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    async fn wait_for_queued(b: &ConcurrencyBudget, max_waiters: usize) {
        while b.waiters.available_permits() == max_waiters {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn concurrency_budget_timeout_cancellation_queue_cap_and_close()
    -> Result<(), Box<dyn std::error::Error>> {
        let b = ConcurrencyBudget::with_max_waiters(1, 2);
        let s1 = b.try_acquire()?;
        let bc = b.clone();
        let w = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(2)).await });
        wait_for_queued(&b, 2).await;
        assert_eq!(b.waiters.available_permits(), 1);
        drop(s1);
        let s2 = w.await??;
        assert_eq!(
            (b.slots.available_permits(), b.waiters.available_permits()),
            (0, 2)
        );
        drop(s2);
        assert_eq!(
            (b.slots.available_permits(), b.waiters.available_permits()),
            (1, 2)
        );

        let s1 = b.try_acquire()?;
        let win = Duration::from_millis(30);
        let Err(err) = b.acquire_timeout(win).await else {
            return Err("expected timeout".into());
        };
        assert!(matches!(err, BudgetAcquireError::Timeout { timeout, .. } if timeout == win));
        assert!(err.source().is_some() && b.waiters.available_permits() == 2);
        drop(s1);
        assert!(b.slots.available_permits() == 1 && b.try_acquire().is_ok());

        let b = ConcurrencyBudget::with_max_waiters(1, 1);
        let s1 = b.try_acquire()?;
        let bc = b.clone();
        let h = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        h.abort();
        let _ = h.await;
        assert_eq!(b.waiters.available_permits(), 1);
        drop(s1);
        assert!(b.slots.available_permits() == 1 && b.try_acquire().is_ok());

        let _s1 = b.try_acquire()?;
        let bc = b.clone();
        let q = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        assert!(matches!(
            b.acquire_timeout(Duration::from_secs(5)).await,
            Err(BudgetAcquireError::QueueFull { max_waiters: 1 })
        ));
        b.slots.close();
        assert!(matches!(q.await?, Err(BudgetAcquireError::Closed)));
        assert_eq!(b.waiters.available_permits(), 1);
        assert!(matches!(
            b.acquire_timeout(Duration::from_secs(5)).await,
            Err(BudgetAcquireError::Closed)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn read_bounded_body_enforces_limit() -> Result<(), Box<dyn std::error::Error>> {
        let dl = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            read_bounded_body(Body::from("hello"), 8, dl)
                .await?
                .as_ref(),
            b"hello"
        );
        assert!(matches!(
            read_bounded_body(Body::from("0123456789"), 4, dl).await,
            Err(BodyReadError::LengthLimit)
        ));
        Ok(())
    }
}
