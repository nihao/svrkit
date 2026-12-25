//! Concurrency admission budgets, permit-retaining response buffers, bounded body reading,
//! and cancellation-aware bounded JSON serialization.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::header;
use axum::response::{IntoResponse as _, Response};
use serde::Serialize;
use svrkit_runtime::cancel::{CancellationToken, CancelledError};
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

/// Active concurrency permit that can be bound to response [`Bytes`] so the slot is released
/// only once the response payload is fully drained/dropped.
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

    /// Binds this slot's permit to `bytes`, holding the permit until all clones of the returned
    /// [`Bytes`] are dropped.
    #[must_use]
    pub fn retain_bytes(self, bytes: Bytes) -> Bytes {
        retain_with_permit(self.permit, bytes)
    }

    /// Binds this slot's permit to `bytes`.
    #[must_use]
    pub fn retain_vec(self, bytes: Vec<u8>) -> Bytes {
        retain_with_permit(self.permit, bytes)
    }

    /// Binds a clone of this slot's permit to `bytes` while keeping `self` alive.
    #[must_use]
    pub fn retain_shared_bytes(&self, bytes: Bytes) -> Bytes {
        retain_with_permit(Arc::clone(&self.permit), bytes)
    }
}

fn retain_with_permit<B: AsRef<[u8]> + Send + Sync + 'static>(
    permit: Arc<OwnedSemaphorePermit>,
    bytes: B,
) -> Bytes {
    Bytes::from_owner(PermitBoundBytes {
        bytes,
        _permit: permit,
    })
}

struct PermitBoundBytes<B> {
    bytes: B,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for PermitBoundBytes<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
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

/// Convenience wrapper for admitting and retaining a response payload under a [`ConcurrencyBudget`].
pub struct ResponseSlot {
    slot: AdmittedSlot,
}

impl ResponseSlot {
    /// Tries to admit a response slot without blocking.
    pub fn try_admit(budget: &ConcurrencyBudget) -> Result<Self, TryAcquireError> {
        budget.try_acquire().map(|slot| Self { slot })
    }

    /// Returns a shared handle to the underlying semaphore permit.
    #[must_use]
    pub fn permit(&self) -> Arc<OwnedSemaphorePermit> {
        self.slot.permit()
    }

    /// Binds this response slot's permit to `bytes`.
    #[must_use]
    pub fn retain_vec(self, bytes: Vec<u8>) -> Bytes {
        self.slot.retain_vec(bytes)
    }
}

/// Byte-limited, cancellation-aware [`Write`] sink for `serde_json` serialization.
pub struct BoundedJsonWriter<'a> {
    bytes: Vec<u8>,
    cancel: &'a CancellationToken,
    maximum: usize,
    failure: Option<BoundedJsonError>,
}

/// Errors returned by [`BoundedJsonWriter::encode_value`].
#[derive(Debug, thiserror::Error)]
pub enum BoundedJsonError {
    #[error("JSON response exceeds {limit} bytes")]
    ByteLimit { limit: usize },
    #[error("JSON response allocation failed")]
    Allocation(#[source] std::collections::TryReserveError),
    #[error("JSON response encoding failed")]
    Encoding(#[source] serde_json::Error),
    #[error("JSON response encoding cancelled")]
    Cancelled(#[from] CancelledError),
}

impl<'a> BoundedJsonWriter<'a> {
    /// Creates a new bounded JSON writer capped at `maximum` bytes.
    #[must_use]
    pub fn new(maximum: usize, cancel: &'a CancellationToken) -> Self {
        Self {
            bytes: Vec::new(),
            cancel,
            maximum,
            failure: None,
        }
    }

    /// Serializes `value` as JSON into a byte vector bounded by `maximum` bytes and `cancel`.
    pub fn encode_value<T: Serialize>(
        value: &T,
        maximum: usize,
        cancel: &'a CancellationToken,
    ) -> Result<Vec<u8>, BoundedJsonError> {
        let mut writer = Self::new(maximum, cancel);
        let encoded = serde_json::to_writer(&mut writer, value);
        if let Some(error) = writer.failure {
            return Err(error);
        }
        encoded.map_err(BoundedJsonError::Encoding)?;
        cancel.checkpoint()?;
        Ok(writer.bytes)
    }

    fn append(&mut self, bytes: &[u8]) -> Result<usize, BoundedJsonError> {
        self.cancel.checkpoint()?;
        let required = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .filter(|length| *length <= self.maximum)
            .ok_or(BoundedJsonError::ByteLimit {
                limit: self.maximum,
            })?;
        if required > self.bytes.capacity() {
            let capacity = required
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.maximum);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(BoundedJsonError::Allocation)?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
}

impl Write for BoundedJsonWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self.append(bytes) {
            Ok(length) => Ok(length),
            Err(error) => {
                self.failure.get_or_insert(error);
                Err(std::io::Error::other("JSON response write failed"))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Wraps pre-encoded JSON [`Bytes`] as an `application/json` HTTP response.
#[must_use]
pub fn json_bytes_response(bytes: Bytes) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        Body::from(bytes),
    )
        .into_response()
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
    async fn concurrency_budget_retention_timeout_cancellation_queue_cap_and_close() {
        let b = ConcurrencyBudget::new(1);
        let slot = b.try_acquire().unwrap();
        assert!(b.try_acquire().is_err());
        let r1 = slot.retain_vec(b"payload".to_vec());
        let r2 = r1.clone();
        drop(r1);
        assert!(b.try_acquire().is_err() && &r2[..] == b"payload");
        drop(r2);
        assert!(b.try_acquire().is_ok());

        let b = ConcurrencyBudget::with_max_waiters(1, 2);
        let s1 = b.try_acquire().unwrap();
        let bc = b.clone();
        let w = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(2)).await });
        wait_for_queued(&b, 2).await;
        assert_eq!(b.waiters.available_permits(), 1);
        drop(s1);
        let s2 = w.await.unwrap().unwrap();
        assert_eq!(
            (b.slots.available_permits(), b.waiters.available_permits()),
            (0, 2)
        );
        drop(s2);
        assert_eq!(
            (b.slots.available_permits(), b.waiters.available_permits()),
            (1, 2)
        );

        let s1 = b.try_acquire().unwrap();
        let win = Duration::from_millis(30);
        let err = b.acquire_timeout(win).await.unwrap_err();
        assert!(matches!(err, BudgetAcquireError::Timeout { timeout, .. } if timeout == win));
        assert!(err.source().is_some() && b.waiters.available_permits() == 2);
        drop(s1);
        assert!(b.slots.available_permits() == 1 && b.try_acquire().is_ok());

        let b = ConcurrencyBudget::with_max_waiters(1, 1);
        let s1 = b.try_acquire().unwrap();
        let bc = b.clone();
        let h = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        h.abort();
        let _ = h.await;
        assert_eq!(b.waiters.available_permits(), 1);
        drop(s1);
        assert!(b.slots.available_permits() == 1 && b.try_acquire().is_ok());

        let _s1 = b.try_acquire().unwrap();
        let bc = b.clone();
        let q = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
        wait_for_queued(&b, 1).await;
        assert!(matches!(
            b.acquire_timeout(Duration::from_secs(5)).await.unwrap_err(),
            BudgetAcquireError::QueueFull { max_waiters: 1 }
        ));
        b.slots.close();
        assert!(matches!(
            q.await.unwrap().unwrap_err(),
            BudgetAcquireError::Closed
        ));
        assert_eq!(b.waiters.available_permits(), 1);
        assert!(matches!(
            b.acquire_timeout(Duration::from_secs(5)).await.unwrap_err(),
            BudgetAcquireError::Closed
        ));
    }

    #[tokio::test]
    async fn bounded_body_response_slot_and_json_writer() {
        let dl = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            &read_bounded_body(Body::from("hello"), 8, dl).await.unwrap()[..],
            b"hello"
        );
        assert!(matches!(
            read_bounded_body(Body::from("0123456789"), 4, dl).await,
            Err(BodyReadError::LengthLimit)
        ));

        let c = CancellationToken::new();
        let encoded =
            BoundedJsonWriter::encode_value(&serde_json::json!({"a": 1}), 128, &c).unwrap();
        assert_eq!(encoded, br#"{"a":1}"#);
        assert!(matches!(
            BoundedJsonWriter::encode_value(&serde_json::json!({"a": "1234567890"}), 8, &c),
            Err(BoundedJsonError::ByteLimit { limit: 8 })
        ));

        let budget = ConcurrencyBudget::new(1);
        let rslot = ResponseSlot::try_admit(&budget).unwrap();
        assert!(ResponseSlot::try_admit(&budget).is_err());
        let resp = json_bytes_response(rslot.retain_vec(encoded));
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        drop(resp);
        assert!(ResponseSlot::try_admit(&budget).is_ok());

        c.cancel();
        assert!(matches!(
            BoundedJsonWriter::encode_value(&serde_json::json!({"a": 1}), 128, &c),
            Err(BoundedJsonError::Cancelled(_))
        ));
    }
}
