//! Fail-closed, phase-aware transaction retry helpers working uniformly across SQLite and
//! PostgreSQL.
//!
//! Core safety invariants:
//! - [`svrkit_core::DataIntegrityError`] anywhere in an error's `.source()` chain is ALWAYS checked
//!   first and short-circuits immediately to [`RetryClass::Permanent`].
//! - Uncertain commit outcomes ([`CommitPhase::DuringCommit`] I/O drops, SQLSTATE `08007`, etc.)
//!   classify as [`RetryClass::UnknownOutcome`] and are NEVER retried.
//! - Only transactions explicitly marked [`TxReplayability::ReadOnly`] or
//!   [`TxReplayability::Idempotent`] may retry on explicit [`RetryClass::Transient`] failures.

use std::error::Error;
use std::time::Duration;

use svrkit_core::{
    ApplicationError, BoxFuture, CommitPhase, DataIntegrityError, ErrorKind, RetryClass,
    UnknownOutcomeError, contains_corrupt_fact,
};
use svrkit_runtime::CancellationToken;
use thiserror::Error;

use crate::db::{Db, DbTx};
use crate::error::{DbError, classify_db_error_chain_in_phase};

/// Explicit replayability contract for transaction execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxReplayability {
    /// Mutation is not safely replayable; executes at most once and never retries.
    NonReplayable,
    /// Read-only transaction (`READ ONLY`); safe to retry full transaction on transient errors.
    ReadOnly,
    /// Idempotent mutation; safe to retry full transaction on explicit pre-commit transient
    /// errors or server-confirmed rollback (`40001`/`40P01`/`SQLITE_BUSY`).
    Idempotent,
}

impl TxReplayability {
    #[must_use]
    pub const fn is_replayable(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Idempotent)
    }

    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Transaction isolation level used by PostgreSQL transaction retry helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum TxIsolation {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl TxIsolation {
    /// Returns the exact PostgreSQL `BEGIN ...` statement for this isolation level and
    /// replayability.
    #[must_use]
    pub const fn begin_sql(self, replayability: TxReplayability) -> &'static str {
        match (self, replayability.is_read_only()) {
            (Self::ReadCommitted, false) => "BEGIN ISOLATION LEVEL READ COMMITTED",
            (Self::ReadCommitted, true) => "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY",
            (Self::RepeatableRead, false) => "BEGIN ISOLATION LEVEL REPEATABLE READ",
            (Self::RepeatableRead, true) => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            (Self::Serializable, false) => "BEGIN ISOLATION LEVEL SERIALIZABLE",
            (Self::Serializable, true) => "BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY",
        }
    }
}

/// Value-typed retry policy for database transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub isolation: TxIsolation,
}

impl Default for TxRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(500),
            isolation: TxIsolation::ReadCommitted,
        }
    }
}

impl TxRetryPolicy {
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = if max_attempts == 0 { 1 } else { max_attempts };
        self
    }

    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    #[must_use]
    pub const fn with_isolation(mut self, isolation: TxIsolation) -> Self {
        self.isolation = isolation;
        self
    }

    #[must_use]
    pub const fn effective_max_attempts(self) -> u32 {
        if self.max_attempts == 0 {
            1
        } else {
            self.max_attempts
        }
    }
}

/// Pure outcome of deciding whether a failed transaction attempt should retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRetryDecision {
    Retry { backoff: Duration },
    Stop { class: RetryClass },
}

/// Computes deterministic capped exponential backoff for 1-indexed `attempt`.
#[must_use]
pub fn compute_retry_backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    if initial.is_zero() || max.is_zero() {
        return Duration::ZERO;
    }
    let exp = attempt.saturating_sub(1).min(20);
    let factor = 1_u32 << exp;
    let scaled = initial.saturating_mul(factor);
    if scaled > max { max } else { scaled }
}

/// Pure fail-closed transaction retry decision.
#[must_use]
pub fn decide_tx_retry(
    replayability: TxReplayability,
    attempt: u32,
    policy: TxRetryPolicy,
    class: RetryClass,
) -> TxRetryDecision {
    if !replayability.is_replayable() {
        return TxRetryDecision::Stop { class };
    }
    if class != RetryClass::Transient {
        return TxRetryDecision::Stop { class };
    }
    if attempt >= policy.effective_max_attempts() {
        return TxRetryDecision::Stop { class };
    }
    TxRetryDecision::Retry {
        backoff: compute_retry_backoff(attempt, policy.initial_backoff, policy.max_backoff),
    }
}

/// Structured error returned by [`retry_tx`].
#[derive(Debug, Error)]
pub enum TxRetryError<E> {
    #[error("transaction cancelled before completion")]
    Cancelled,
    #[error("failed to begin transaction: {0}")]
    Begin(#[source] DbError),
    #[error("transaction body failed after {attempts} attempt(s): {source}")]
    Body {
        attempts: u32,
        #[source]
        source: E,
    },
    #[error("transaction commit failed after {attempts} attempt(s): {source}")]
    Commit {
        attempts: u32,
        #[source]
        source: DbError,
    },
    #[error("transaction commit outcome is unknown after {attempts} attempt(s): {source}")]
    UnknownCommitOutcome {
        attempts: u32,
        #[source]
        source: UnknownOutcomeError,
    },
}

impl<E> From<TxRetryError<E>> for ApplicationError
where
    E: Into<ApplicationError> + Error + Send + Sync + 'static,
{
    fn from(err: TxRetryError<E>) -> Self {
        match err {
            TxRetryError::Cancelled => {
                Self::unavailable("TRANSACTION_CANCELLED", "Transaction was cancelled")
            }
            TxRetryError::Begin(db_err) | TxRetryError::Commit { source: db_err, .. } => {
                Self::from(db_err)
            }
            TxRetryError::Body { source, .. } => {
                if contains_corrupt_fact(&source) {
                    return Self::corrupt_fact(DataIntegrityError::with_source(
                        "transaction",
                        "body",
                        "corrupt persisted fact in transaction body",
                        source,
                    ));
                }
                source.into()
            }
            TxRetryError::UnknownCommitOutcome { source, .. } => {
                Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                    .with_source(source)
            }
        }
    }
}

/// Runs a database transaction with fail-closed, phase-aware retry and cancellation support.
pub async fn retry_tx<T, E, F>(
    db: &Db,
    replayability: TxReplayability,
    policy: TxRetryPolicy,
    cancel: Option<&CancellationToken>,
    mut work: F,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    F: for<'tx> FnMut(&'tx mut DbTx<'static>) -> BoxFuture<'tx, Result<T, E>>,
{
    let mut attempt: u32 = 0;
    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(TxRetryError::Cancelled);
        }
        attempt = attempt.saturating_add(1);

        let mut tx = match db.begin_with(policy.isolation, replayability).await {
            Ok(tx) => tx,
            Err(err) => {
                let class = classify_db_error_chain_in_phase(&err, CommitPhase::BeforeCommit);
                match decide_tx_retry(replayability, attempt, policy, class) {
                    TxRetryDecision::Retry { backoff } => {
                        sleep_with_cancel(backoff, cancel).await?;
                        continue;
                    }
                    TxRetryDecision::Stop { .. } => return Err(TxRetryError::Begin(err)),
                }
            }
        };

        let value = match work(&mut tx).await {
            Ok(v) => v,
            Err(err) => {
                let _ = tx;
                let class = classify_db_error_chain_in_phase(&err, CommitPhase::BeforeCommit);
                match decide_tx_retry(replayability, attempt, policy, class) {
                    TxRetryDecision::Retry { backoff } => {
                        sleep_with_cancel(backoff, cancel).await?;
                        continue;
                    }
                    TxRetryDecision::Stop { .. } => {
                        return Err(TxRetryError::Body {
                            attempts: attempt,
                            source: err,
                        });
                    }
                }
            }
        };

        match tx.commit().await {
            Ok(()) => return Ok(value),
            Err(DbError::UnknownCommitOutcome(unknown)) => {
                return Err(TxRetryError::UnknownCommitOutcome {
                    attempts: attempt,
                    source: unknown,
                });
            }
            Err(err) => {
                let class = classify_db_error_chain_in_phase(&err, CommitPhase::DuringCommit);
                if class == RetryClass::UnknownOutcome {
                    return Err(TxRetryError::UnknownCommitOutcome {
                        attempts: attempt,
                        source: UnknownOutcomeError::with_source(
                            "transaction commit failed with unknown outcome",
                            err,
                        ),
                    });
                }
                match decide_tx_retry(replayability, attempt, policy, class) {
                    TxRetryDecision::Retry { backoff } => {
                        sleep_with_cancel(backoff, cancel).await?;
                        continue;
                    }
                    TxRetryDecision::Stop { .. } => {
                        return Err(TxRetryError::Commit {
                            attempts: attempt,
                            source: err,
                        });
                    }
                }
            }
        }
    }
}

/// Convenience helper retrying a read-only snapshot transaction.
pub async fn retry_read_only_tx<T, E, F>(
    db: &Db,
    policy: TxRetryPolicy,
    cancel: Option<&CancellationToken>,
    work: F,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    F: for<'tx> FnMut(&'tx mut DbTx<'static>) -> BoxFuture<'tx, Result<T, E>>,
{
    retry_tx(db, TxReplayability::ReadOnly, policy, cancel, work).await
}

/// Convenience helper retrying an idempotent write transaction.
pub async fn retry_idempotent_tx<T, E, F>(
    db: &Db,
    policy: TxRetryPolicy,
    cancel: Option<&CancellationToken>,
    work: F,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    F: for<'tx> FnMut(&'tx mut DbTx<'static>) -> BoxFuture<'tx, Result<T, E>>,
{
    retry_tx(db, TxReplayability::Idempotent, policy, cancel, work).await
}

async fn sleep_with_cancel<E>(
    backoff: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<(), TxRetryError<E>> {
    if backoff.is_zero() {
        return Ok(());
    }
    match cancel {
        Some(token) => {
            tokio::select! {
                () = token.cancelled() => Err(TxRetryError::Cancelled),
                () = tokio::time::sleep(backoff) => Ok(()),
            }
        }
        None => {
            tokio::time::sleep(backoff).await;
            Ok(())
        }
    }
}
