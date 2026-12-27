//! Concurrency admission budgets (re-exported from [`svrkit_tower`]) and Axum bounded body
//! reading helpers.

use axum::body::{Body, Bytes, to_bytes};
use tokio::time::Instant;

pub use svrkit_tower::{
    AdmittedSlot, BudgetAcquireError, BudgetKind, ConcurrencyBudget, ConcurrencyLimitBodyFuture,
    ConcurrencyLimitBodyLayer, ConcurrencyLimitBodyService, PermitBoundBody,
    RequestConcurrencyBudget, StreamSubscriptionBudget,
};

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
    use std::time::Duration;

    use super::*;

    async fn wait_for_queued(b: &ConcurrencyBudget, max_waiters: usize) {
        while b.available_waiters() == max_waiters {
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
        assert_eq!(b.available_waiters(), 1);
        drop(s1);
        let s2 = w.await??;
        assert_eq!((b.available_permits(), b.available_waiters()), (0, 2));
        drop(s2);
        assert_eq!((b.available_permits(), b.available_waiters()), (1, 2));

        let s1 = b.try_acquire()?;
        let win = Duration::from_millis(30);
        let Err(err) = b.acquire_timeout(win).await else {
            return Err("expected timeout".into());
        };
        assert!(matches!(err, BudgetAcquireError::Timeout { timeout, .. } if timeout == win));
        assert!(err.source().is_some() && b.available_waiters() == 2);
        drop(s1);
        assert!(b.available_permits() == 1 && b.try_acquire().is_ok());

        let b = ConcurrencyBudget::with_max_waiters(1, 1);
        let s1 = b.try_acquire()?;
        let bc = b.clone();
        let h = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        h.abort();
        let _ = h.await;
        assert_eq!(b.available_waiters(), 1);
        drop(s1);
        assert!(b.available_permits() == 1 && b.try_acquire().is_ok());

        let _s1 = b.try_acquire()?;
        let bc = b.clone();
        let q = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        assert!(matches!(
            b.acquire_timeout(Duration::from_secs(5)).await,
            Err(BudgetAcquireError::QueueFull { max_waiters: 1 })
        ));
        b.close();
        assert!(matches!(q.await?, Err(BudgetAcquireError::Closed)));
        assert_eq!(b.available_waiters(), 1);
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
