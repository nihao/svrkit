//! Orphan-rule-compliant `sqlx::Error` classification and fail-closed PostgreSQL transaction
//! retry helpers.
//!
//! Core safety invariants:
//! - [`svrkit_core::DataIntegrityError`] anywhere in an error's `.source()` chain is ALWAYS checked first and
//!   short-circuits immediately to [`RetryClass::Permanent`].
//! - Uncertain commit outcomes (`CommitPhase::DuringCommit` I/O drops, SQLSTATE `08007`, protocol
//!   errors during commit, etc.) classify as [`RetryClass::UnknownOutcome`] and are NEVER retried.
//! - Only transactions explicitly marked [`TxReplayability::ReadOnly`] or
//!   [`TxReplayability::Idempotent`] may retry on explicit [`RetryClass::Transient`] failures.

use std::error::Error;
use std::future::Future;

use sqlx::{PgPool, Postgres, Transaction};
use svrkit_core::{
    ClassifyRetry, CommitPhase, RetryClass, UnknownOutcomeError, classify_error_chain_in_phase,
    classify_io_error_in_phase, contains_corrupt_fact,
};
use svrkit_runtime::CancellationToken;
use thiserror::Error;

use std::time::Duration;

use crate::error::{PgError, PgSqlxError};
use crate::idempotency::PgIdempotencyError;
use crate::sqlstate::classify_sqlstate_in_phase;

/// Explicit replayability contract for transaction execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxReplayability {
    /// Mutation is not safely replayable; executes at most once and never retries.
    NonReplayable,
    /// Read-only transaction (`READ ONLY`); safe to retry full transaction on transient errors.
    ReadOnly,
    /// Idempotent mutation; safe to retry full transaction on explicit pre-commit transient
    /// errors or server-confirmed rollback (`40001`/`40P01`).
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

/// PostgreSQL transaction isolation level used by the transaction retry helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum TxIsolation {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl TxIsolation {
    /// Returns the exact SQL `BEGIN ...` statement for this isolation level and replayability.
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

/// Value-typed retry policy for PostgreSQL transactions.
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
    _phase: CommitPhase,
    class: RetryClass,
) -> TxRetryDecision {
    if !replayability.is_replayable() {
        return TxRetryDecision::Stop { class };
    }
    if !class.may_retry_safely() {
        return TxRetryDecision::Stop { class };
    }
    if attempt >= policy.effective_max_attempts() {
        return TxRetryDecision::Stop { class };
    }
    TxRetryDecision::Retry {
        backoff: compute_retry_backoff(attempt, policy.initial_backoff, policy.max_backoff),
    }
}

/// Classifies a [`sqlx::Error`] assuming [`CommitPhase::BeforeCommit`].
///
/// Priority:
/// 1. Any [`svrkit_core::DataIntegrityError`] in the error chain -> [`RetryClass::Permanent`].
/// 2. Any [`UnknownOutcomeError`] in the error chain -> [`RetryClass::UnknownOutcome`].
/// 3. SQLSTATE / I/O / pool classification.
#[must_use]
pub fn classify_sqlx_error(err: &sqlx::Error) -> RetryClass {
    classify_sqlx_error_in_phase(err, CommitPhase::BeforeCommit)
}

/// Classifies a [`sqlx::Error`] with explicit [`CommitPhase`] awareness.
///
/// During [`CommitPhase::DuringCommit`], connection/socket drops, pool timeouts, protocol errors,
/// worker crashes, and uncertain SQLSTATE codes (`08000`, `08003`, `08006`, `08007`, `57P01`,
/// `57P02`) map to [`RetryClass::UnknownOutcome`] and must NEVER be blindly retried.
#[must_use]
pub fn classify_sqlx_error_in_phase(err: &sqlx::Error, phase: CommitPhase) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    if contains_unknown_outcome_in_sqlx(err) {
        return RetryClass::UnknownOutcome;
    }

    match err {
        sqlx::Error::ColumnDecode { source, .. }
        | sqlx::Error::Decode(source)
        | sqlx::Error::Configuration(source) => {
            if contains_corrupt_fact(&**source) {
                return RetryClass::Permanent;
            }
            RetryClass::Permanent
        }
        sqlx::Error::Database(db_err) => db_err.code().map_or(RetryClass::Permanent, |code| {
            classify_sqlstate_in_phase(code.as_ref(), phase)
        }),
        sqlx::Error::Io(io_err) => classify_io_error_in_phase(io_err, phase),
        sqlx::Error::PoolTimedOut => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::Protocol(_) | sqlx::Error::WorkerCrashed => match phase {
            CommitPhase::BeforeCommit => RetryClass::Permanent,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::Migrate(migrate_err) => classify_pg_error_chain_in_phase(migrate_err, phase),
        _ => RetryClass::Permanent,
    }
}

fn contains_unknown_outcome_in_sqlx(err: &(dyn Error + 'static)) -> bool {
    let mut cur = Some(err);
    while let Some(cause) = cur {
        if cause.is::<UnknownOutcomeError>() {
            return true;
        }
        cur = cause.source();
    }
    false
}

/// Classifies an arbitrary error chain containing PostgreSQL / `sqlx` / `svrkit-core` causes
/// assuming [`CommitPhase::BeforeCommit`].
#[must_use]
pub fn classify_pg_error_chain(err: &(dyn Error + 'static)) -> RetryClass {
    classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit)
}

/// Classifies an arbitrary error chain containing PostgreSQL / `sqlx` / `svrkit-core` causes with
/// explicit [`CommitPhase`] awareness.
///
/// Priority:
/// 1. [`svrkit_core::DataIntegrityError`] anywhere in `.source()` -> [`RetryClass::Permanent`].
/// 2. [`UnknownOutcomeError`] anywhere in `.source()` -> [`RetryClass::UnknownOutcome`].
/// 3. [`PgSqlxError`] / [`sqlx::Error`] anywhere in `.source()` -> [`classify_sqlx_error_in_phase`].
/// 4. Falls back to [`classify_error_chain_in_phase`] (`ApplicationError`, `std::io::Error`, else
///    fail-closed [`RetryClass::Permanent`]).
#[must_use]
pub fn classify_pg_error_chain_in_phase(
    err: &(dyn Error + 'static),
    phase: CommitPhase,
) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }

    let mut cur = Some(err);
    while let Some(cause) = cur {
        if cause.is::<UnknownOutcomeError>() {
            return RetryClass::UnknownOutcome;
        }
        if let Some(wrapped) = cause.downcast_ref::<PgSqlxError>() {
            return classify_sqlx_error_in_phase(wrapped.as_inner(), phase);
        }
        if let Some(sqlx_err) = cause.downcast_ref::<sqlx::Error>() {
            return classify_sqlx_error_in_phase(sqlx_err, phase);
        }
        if let Some(pg_err) = cause.downcast_ref::<sqlx::postgres::PgDatabaseError>() {
            return classify_sqlstate_in_phase(pg_err.code(), phase);
        }
        if let Some(pg_err) = cause.downcast_ref::<PgError>() {
            return match pg_err {
                PgError::Database(e) => classify_sqlx_error_in_phase(e, phase),
                PgError::Migrate(e) => classify_pg_error_chain_in_phase(e, phase),
                _ => RetryClass::Permanent,
            };
        }
        if let Some(idem_err) = cause.downcast_ref::<PgIdempotencyError>() {
            return match idem_err {
                PgIdempotencyError::Database(e) => classify_sqlx_error_in_phase(e, phase),
                _ => RetryClass::Permanent,
            };
        }
        cur = cause.source();
    }

    classify_error_chain_in_phase(err, phase)
}

// Orphan-rule-compliant ClassifyRetry implementations strictly on local types.

impl ClassifyRetry for PgSqlxError {
    fn retry_class(&self) -> RetryClass {
        classify_sqlx_error(&self.0)
    }
}

impl ClassifyRetry for PgError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Database(err) => classify_sqlx_error(err),
            Self::Migrate(err) => classify_pg_error_chain(err),
            _ => RetryClass::Permanent,
        }
    }
}

impl ClassifyRetry for PgIdempotencyError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Database(err) => classify_sqlx_error(err),
            _ => RetryClass::Permanent,
        }
    }
}

/// Terminal error returned by [`retry_transaction`] and its convenience wrappers.
#[derive(Debug, Error)]
pub enum TxRetryError<E> {
    #[error("transaction retry cancelled after {attempts} attempt(s)")]
    Cancelled { attempts: u32 },
    #[error("failed to begin transaction after {attempts} attempt(s) ({class:?})")]
    Begin {
        attempts: u32,
        class: RetryClass,
        #[source]
        source: PgSqlxError,
    },
    #[error("transaction operation failed after {attempts} attempt(s) ({class:?})")]
    Operation {
        attempts: u32,
        class: RetryClass,
        #[source]
        source: E,
    },
    #[error("transaction commit failed after {attempts} attempt(s) ({class:?})")]
    Commit {
        attempts: u32,
        class: RetryClass,
        #[source]
        source: PgSqlxError,
    },
    #[error(
        "transaction commit outcome is unknown after {attempts} attempt(s); do not blindly retry without receipt reconciliation"
    )]
    UnknownCommitOutcome {
        attempts: u32,
        #[source]
        source: UnknownOutcomeError,
    },
}

impl<E> TxRetryError<E> {
    /// Returns the number of transaction attempts started before termination.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Cancelled { attempts }
            | Self::Begin { attempts, .. }
            | Self::Operation { attempts, .. }
            | Self::Commit { attempts, .. }
            | Self::UnknownCommitOutcome { attempts, .. } => *attempts,
        }
    }

    /// Returns the final [`RetryClass`] associated with this terminal error.
    #[must_use]
    pub const fn retry_class(&self) -> RetryClass {
        match self {
            Self::Cancelled { .. } => RetryClass::Permanent,
            Self::Begin { class, .. }
            | Self::Operation { class, .. }
            | Self::Commit { class, .. } => *class,
            Self::UnknownCommitOutcome { .. } => RetryClass::UnknownOutcome,
        }
    }
}

impl<E: Error + Send + Sync + 'static> ClassifyRetry for TxRetryError<E> {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        Self::retry_class(self)
    }
}

/// Executes a full PostgreSQL transaction with fail-closed retry semantics.
///
/// - Only retries when `replayability` is [`TxReplayability::ReadOnly`] or
///   [`TxReplayability::Idempotent`] AND the failure classifies as [`RetryClass::Transient`].
/// - Operation failures explicitly roll back the transaction before any retry.
/// - Commit failures are classified under [`CommitPhase::DuringCommit`]: any
///   [`RetryClass::UnknownOutcome`] immediately returns [`TxRetryError::UnknownCommitOutcome`]
///   without retrying.
/// - Any [`svrkit_core::DataIntegrityError`] in the error chain immediately classifies as
///   [`RetryClass::Permanent`] and stops without retrying.
pub async fn retry_transaction<T, E, Op>(
    pool: &PgPool,
    replayability: TxReplayability,
    policy: TxRetryPolicy,
    op: Op,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    Op: for<'tx> FnMut(
        &'tx mut Transaction<'static, Postgres>,
    ) -> svrkit_core::BoxFuture<'tx, Result<T, E>>,
{
    retry_transaction_with(
        pool,
        replayability,
        policy,
        None,
        |err: &E| classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit),
        op,
    )
    .await
}

/// Convenience helper for retrying a [`TxReplayability::ReadOnly`] transaction.
pub async fn retry_read_only_tx<T, E, Op>(
    pool: &PgPool,
    policy: TxRetryPolicy,
    op: Op,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    Op: for<'tx> FnMut(
        &'tx mut Transaction<'static, Postgres>,
    ) -> svrkit_core::BoxFuture<'tx, Result<T, E>>,
{
    retry_transaction(pool, TxReplayability::ReadOnly, policy, op).await
}

/// Convenience helper for retrying a [`TxReplayability::Idempotent`] mutating transaction.
pub async fn retry_idempotent_tx<T, E, Op>(
    pool: &PgPool,
    policy: TxRetryPolicy,
    op: Op,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    Op: for<'tx> FnMut(
        &'tx mut Transaction<'static, Postgres>,
    ) -> svrkit_core::BoxFuture<'tx, Result<T, E>>,
{
    retry_transaction(pool, TxReplayability::Idempotent, policy, op).await
}

/// Executes a full PostgreSQL transaction with custom pre-commit error classification and optional
/// cooperative cancellation via [`CancellationToken`].
///
/// Note: Even if `classify_op` returns `Transient`, any [`svrkit_core::DataIntegrityError`] in `E`'s
/// `.source()` chain is unconditionally overridden to [`RetryClass::Permanent`].
pub async fn retry_transaction_with<T, E, Classify, Op>(
    pool: &PgPool,
    replayability: TxReplayability,
    policy: TxRetryPolicy,
    cancel: Option<CancellationToken>,
    classify_op: Classify,
    op: Op,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    Classify: FnMut(&E) -> RetryClass,
    Op: for<'tx> FnMut(
        &'tx mut Transaction<'static, Postgres>,
    ) -> svrkit_core::BoxFuture<'tx, Result<T, E>>,
{
    let begin_sql = policy.isolation.begin_sql(replayability);
    let mut backend = PgPoolAttemptBackend { pool, begin_sql };
    drive_tx_retry(&mut backend, replayability, policy, cancel, classify_op, op).await
}

/// Internal transaction attempt driver shared by [`retry_transaction_with`] and deterministic
/// offline contract tests so both exercise the exact same state machine.
trait TxAttemptBackend {
    type Tx: Send;

    fn begin(&mut self) -> impl Future<Output = Result<Self::Tx, sqlx::Error>> + Send;
    fn commit(&mut self, tx: Self::Tx) -> impl Future<Output = Result<(), sqlx::Error>> + Send;
    fn rollback(&mut self, tx: Self::Tx) -> impl Future<Output = ()> + Send;
}

struct PgPoolAttemptBackend<'a> {
    pool: &'a PgPool,
    begin_sql: &'static str,
}

impl TxAttemptBackend for PgPoolAttemptBackend<'_> {
    type Tx = Transaction<'static, Postgres>;

    fn begin(&mut self) -> impl Future<Output = Result<Self::Tx, sqlx::Error>> + Send {
        self.pool.begin_with(self.begin_sql)
    }

    fn commit(&mut self, tx: Self::Tx) -> impl Future<Output = Result<(), sqlx::Error>> + Send {
        tx.commit()
    }

    async fn rollback(&mut self, tx: Self::Tx) {
        let _ = tx.rollback().await;
    }
}

async fn drive_tx_retry<T, E, B, Classify, Op>(
    backend: &mut B,
    replayability: TxReplayability,
    policy: TxRetryPolicy,
    cancel: Option<CancellationToken>,
    mut classify_op: Classify,
    mut op: Op,
) -> Result<T, TxRetryError<E>>
where
    E: Error + Send + Sync + 'static,
    B: TxAttemptBackend,
    Classify: FnMut(&E) -> RetryClass,
    Op: for<'tx> FnMut(&'tx mut B::Tx) -> svrkit_core::BoxFuture<'tx, Result<T, E>>,
{
    let mut attempt: u32 = 0;

    loop {
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(TxRetryError::Cancelled { attempts: attempt });
        }
        attempt = attempt.saturating_add(1);

        let mut tx = match backend.begin().await {
            Ok(tx) => tx,
            Err(err) => {
                let class = classify_sqlx_error_in_phase(&err, CommitPhase::BeforeCommit);
                match decide_tx_retry(
                    replayability,
                    attempt,
                    policy,
                    CommitPhase::BeforeCommit,
                    class,
                ) {
                    TxRetryDecision::Retry { backoff } => {
                        sleep_or_cancel(backoff, cancel.as_ref(), attempt).await?;
                        continue;
                    }
                    TxRetryDecision::Stop { class } => {
                        return Err(TxRetryError::Begin {
                            attempts: attempt,
                            class,
                            source: PgSqlxError(err),
                        });
                    }
                }
            }
        };

        let outcome = op(&mut tx).await;
        match outcome {
            Ok(value) => match backend.commit(tx).await {
                Ok(()) => return Ok(value),
                Err(commit_err) => {
                    let class =
                        classify_sqlx_error_in_phase(&commit_err, CommitPhase::DuringCommit);
                    if class == RetryClass::UnknownOutcome {
                        return Err(TxRetryError::UnknownCommitOutcome {
                            attempts: attempt,
                            source: UnknownOutcomeError::with_source(
                                "PostgreSQL COMMIT failed with uncertain outcome",
                                PgSqlxError(commit_err),
                            ),
                        });
                    }
                    match decide_tx_retry(
                        replayability,
                        attempt,
                        policy,
                        CommitPhase::DuringCommit,
                        class,
                    ) {
                        TxRetryDecision::Retry { backoff } => {
                            sleep_or_cancel(backoff, cancel.as_ref(), attempt).await?;
                            continue;
                        }
                        TxRetryDecision::Stop { class } => {
                            return Err(TxRetryError::Commit {
                                attempts: attempt,
                                class,
                                source: PgSqlxError(commit_err),
                            });
                        }
                    }
                }
            },
            Err(err) => {
                backend.rollback(tx).await;
                let class = if contains_corrupt_fact(&err) {
                    RetryClass::Permanent
                } else {
                    classify_op(&err)
                };
                match decide_tx_retry(
                    replayability,
                    attempt,
                    policy,
                    CommitPhase::BeforeCommit,
                    class,
                ) {
                    TxRetryDecision::Retry { backoff } => {
                        sleep_or_cancel(backoff, cancel.as_ref(), attempt).await?;
                        continue;
                    }
                    TxRetryDecision::Stop { class } => {
                        return Err(TxRetryError::Operation {
                            attempts: attempt,
                            class,
                            source: err,
                        });
                    }
                }
            }
        }
    }
}

async fn sleep_or_cancel<E>(
    backoff: std::time::Duration,
    cancel: Option<&CancellationToken>,
    attempts: u32,
) -> Result<(), TxRetryError<E>> {
    if backoff.is_zero() {
        return Ok(());
    }
    match cancel {
        Some(token) => {
            tokio::select! {
                () = token.cancelled() => Err(TxRetryError::Cancelled { attempts }),
                () = tokio::time::sleep(backoff) => Ok(()),
            }
        }
        None => {
            tokio::time::sleep(backoff).await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::fmt;
    use std::io;
    use std::time::Duration;

    use sqlx::error::{DatabaseError, ErrorKind};
    use svrkit_core::DataIntegrityError;

    use super::*;

    #[derive(Debug)]
    struct MockPgDbError {
        code: String,
        message: String,
    }

    impl MockPgDbError {
        fn new(code: &str) -> Self {
            Self {
                code: code.to_owned(),
                message: format!("mock pg error {code}"),
            }
        }
    }

    impl fmt::Display for MockPgDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl Error for MockPgDbError {}

    impl DatabaseError for MockPgDbError {
        fn message(&self) -> &str {
            &self.message
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(&self.code))
        }

        fn as_error(&self) -> &(dyn Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    fn sqlx_db_err(code: &str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(MockPgDbError::new(code)))
    }

    #[test]
    fn classify_sqlx_error_distinguishes_before_commit_during_commit_and_corrupt_fact() {
        // SQLSTATE codes
        let cases = [
            ("40001", RetryClass::Transient, RetryClass::Transient),
            ("40P01", RetryClass::Transient, RetryClass::Transient),
            ("55P03", RetryClass::Transient, RetryClass::Transient),
            ("53300", RetryClass::Transient, RetryClass::Transient),
            (
                "08007",
                RetryClass::UnknownOutcome,
                RetryClass::UnknownOutcome,
            ),
            ("08006", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("08003", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("57P01", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("57P02", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("57014", RetryClass::Permanent, RetryClass::Permanent),
            ("23505", RetryClass::Permanent, RetryClass::Permanent),
            ("42501", RetryClass::Permanent, RetryClass::Permanent),
        ];
        for (code, before, during) in cases {
            let err = sqlx_db_err(code);
            assert_eq!(classify_sqlx_error(&err), before, "before commit {code}");
            assert_eq!(
                classify_sqlx_error_in_phase(&err, CommitPhase::DuringCommit),
                during,
                "during commit {code}"
            );
        }

        // IO errors: transient before commit, UnknownOutcome during commit.
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
        ] {
            let err = sqlx::Error::Io(io::Error::new(kind, "socket dropped"));
            assert_eq!(classify_sqlx_error(&err), RetryClass::Transient);
            assert_eq!(
                classify_sqlx_error_in_phase(&err, CommitPhase::DuringCommit),
                RetryClass::UnknownOutcome
            );
        }

        // PoolTimedOut / Protocol / RowNotFound
        assert_eq!(
            classify_sqlx_error(&sqlx::Error::PoolTimedOut),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlx_error_in_phase(&sqlx::Error::PoolTimedOut, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlx_error_in_phase(
                &sqlx::Error::Protocol("desync".into()),
                CommitPhase::BeforeCommit
            ),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlx_error_in_phase(
                &sqlx::Error::Protocol("desync".into()),
                CommitPhase::DuringCommit
            ),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlx_error(&sqlx::Error::RowNotFound),
            RetryClass::Permanent
        );

        // DataIntegrityError ALWAYS short-circuits to Permanent even inside Io or ColumnDecode.
        let corrupt_in_decode = sqlx::Error::ColumnDecode {
            index: "command_digest".into(),
            source: Box::new(DataIntegrityError::new(
                "receipts",
                "command_digest",
                "bad len",
            )),
        };
        assert_eq!(
            classify_sqlx_error(&corrupt_in_decode),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlx_error_in_phase(&corrupt_in_decode, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        let corrupt_in_io = sqlx::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            DataIntegrityError::new("receipts", "payload", "bad json"),
        ));
        assert_eq!(classify_sqlx_error(&corrupt_in_io), RetryClass::Permanent);
        assert_eq!(
            classify_sqlx_error_in_phase(&corrupt_in_io, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        // Root re-exports match direct sqlstate module classifiers.
        assert_eq!(crate::classify_sqlstate("40001"), RetryClass::Transient);
        assert_eq!(
            crate::classify_sqlstate_in_phase("08006", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            crate::sqlstate::classify_sqlstate("08007"),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            crate::sqlstate::classify_sqlstate("23505"),
            RetryClass::Permanent
        );

        // Local newtype ClassifyRetry compliance (orphan-rule safe).
        let wrapped = PgSqlxError(sqlx_db_err("40001"));
        assert_eq!(wrapped.retry_class(), RetryClass::Transient);
        let pg_corrupt = PgError::Corrupt(DataIntegrityError::new("t", "c", "corrupt"));
        assert_eq!(pg_corrupt.retry_class(), RetryClass::Permanent);

        // Error-chain classification across ApplicationError, PgError, PgIdempotencyError, and UnknownOutcomeError.
        let app_wrapped =
            svrkit_core::ApplicationError::internal_with_source(PgSqlxError(sqlx_db_err("08006")));
        assert_eq!(classify_pg_error_chain(&app_wrapped), RetryClass::Transient);
        assert_eq!(
            classify_pg_error_chain_in_phase(&app_wrapped, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert!(
            !classify_pg_error_chain_in_phase(&app_wrapped, CommitPhase::DuringCommit)
                .may_retry_safely()
        );

        let idem_mismatch = PgIdempotencyError::KeyConflict;
        assert_eq!(idem_mismatch.retry_class(), RetryClass::Permanent);
        assert_eq!(
            classify_pg_error_chain(&idem_mismatch),
            RetryClass::Permanent
        );

        let idem_transient = PgIdempotencyError::Database(sqlx_db_err("40P01"));
        assert_eq!(idem_transient.retry_class(), RetryClass::Transient);
        assert_eq!(
            classify_pg_error_chain(&idem_transient),
            RetryClass::Transient
        );
    }

    /// Deterministic transaction attempt backend exercising the exact production `drive_tx_retry`
    /// state machine (including explicit rollback verification and custom classifier override).
    #[derive(Debug)]
    enum ScriptedStep {
        BeginErr(sqlx::Error),
        OpErr(PgIdempotencyError),
        CommitErr(sqlx::Error),
        CommitOk(u64),
    }

    struct ScriptedAttemptBackend {
        steps: std::collections::VecDeque<ScriptedStep>,
        attempts: u32,
        rollbacks: u32,
    }

    impl ScriptedAttemptBackend {
        fn new(steps: impl Into<std::collections::VecDeque<ScriptedStep>>) -> Self {
            Self {
                steps: steps.into(),
                attempts: 0,
                rollbacks: 0,
            }
        }
    }

    impl TxAttemptBackend for ScriptedAttemptBackend {
        type Tx = Option<ScriptedStep>;

        async fn begin(&mut self) -> Result<Self::Tx, sqlx::Error> {
            self.attempts += 1;
            match self.steps.pop_front().expect("scripted step") {
                ScriptedStep::BeginErr(err) => Err(err),
                other => Ok(Some(other)),
            }
        }

        async fn commit(&mut self, tx: Self::Tx) -> Result<(), sqlx::Error> {
            match tx.expect("commit step") {
                ScriptedStep::CommitOk(_) => Ok(()),
                ScriptedStep::CommitErr(err) => Err(err),
                _ => unreachable!("unexpected commit step"),
            }
        }

        async fn rollback(&mut self, _tx: Self::Tx) {
            self.rollbacks += 1;
        }
    }

    fn scripted_op(
        tx: &mut Option<ScriptedStep>,
    ) -> svrkit_core::BoxFuture<'_, Result<u64, PgIdempotencyError>> {
        Box::pin(async move {
            match tx.take().expect("tx step") {
                ScriptedStep::OpErr(err) => Err(err),
                ScriptedStep::CommitOk(val) => {
                    *tx = Some(ScriptedStep::CommitOk(val));
                    Ok(val)
                }
                ScriptedStep::CommitErr(err) => {
                    *tx = Some(ScriptedStep::CommitErr(err));
                    Ok(0)
                }
                ScriptedStep::BeginErr(_) => unreachable!("handled in begin"),
            }
        })
    }

    #[tokio::test]
    async fn tx_retry_loop_respects_replayability_commit_unknown_corrupt_fact_and_cancel() {
        let fast = TxRetryPolicy::default()
            .with_max_attempts(3)
            .with_backoff(Duration::from_millis(1), Duration::from_millis(2));

        // 1. Transient begin (PoolTimedOut), op (40001 -> explicit rollback), and commit (40001) retry and succeed.
        let fast_4 = fast.with_max_attempts(4);
        let mut backend = ScriptedAttemptBackend::new([
            ScriptedStep::BeginErr(sqlx::Error::PoolTimedOut),
            ScriptedStep::OpErr(PgIdempotencyError::Database(sqlx_db_err("40001"))),
            ScriptedStep::CommitErr(sqlx_db_err("40001")),
            ScriptedStep::CommitOk(99),
        ]);
        let val = drive_tx_retry(
            &mut backend,
            TxReplayability::Idempotent,
            fast_4,
            None,
            |err| classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit),
            scripted_op,
        )
        .await
        .unwrap();
        assert_eq!((val, backend.attempts, backend.rollbacks), (99, 4, 1));

        // 2. Commit disconnect (08006 / EOF) -> UnknownCommitOutcome, stops immediately on attempt 1!
        let mut backend = ScriptedAttemptBackend::new([
            ScriptedStep::CommitErr(sqlx_db_err("08006")),
            ScriptedStep::CommitOk(1),
        ]);
        let err_unknown = drive_tx_retry(
            &mut backend,
            TxReplayability::Idempotent,
            fast,
            None,
            |err| classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit),
            scripted_op,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_unknown,
            TxRetryError::UnknownCommitOutcome { attempts: 1, .. }
        ));
        assert_eq!(err_unknown.retry_class(), RetryClass::UnknownOutcome);

        // 3. DataIntegrityError -> Permanent even if custom classifier wrongly claims Transient!
        let mut backend = ScriptedAttemptBackend::new([
            ScriptedStep::OpErr(PgIdempotencyError::Corrupt(DataIntegrityError::new(
                "receipts", "digest", "bad",
            ))),
            ScriptedStep::CommitOk(1),
        ]);
        let err_corrupt = drive_tx_retry(
            &mut backend,
            TxReplayability::Idempotent,
            fast,
            None,
            |_| RetryClass::Transient,
            scripted_op,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_corrupt,
            TxRetryError::Operation {
                attempts: 1,
                class: RetryClass::Permanent,
                ..
            }
        ));
        assert_eq!(backend.rollbacks, 1);
        assert_eq!(err_corrupt.retry_class(), RetryClass::Permanent);

        // 4. NonReplayable NEVER retries even on transient 40001.
        let mut backend = ScriptedAttemptBackend::new([
            ScriptedStep::OpErr(PgIdempotencyError::Database(sqlx_db_err("40001"))),
            ScriptedStep::CommitOk(1),
        ]);
        let err_non_replay = drive_tx_retry(
            &mut backend,
            TxReplayability::NonReplayable,
            fast,
            None,
            |err| classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit),
            scripted_op,
        )
        .await
        .unwrap_err();
        assert_eq!(err_non_replay.attempts(), 1);
        assert_eq!(backend.rollbacks, 1);

        // 5. Cancelled token aborts before starting attempt.
        let token = CancellationToken::new();
        token.cancel();
        let mut backend = ScriptedAttemptBackend::new([ScriptedStep::CommitOk(1)]);
        let err_cancel = drive_tx_retry(
            &mut backend,
            TxReplayability::ReadOnly,
            fast,
            Some(token),
            |err| classify_pg_error_chain_in_phase(err, CommitPhase::BeforeCommit),
            scripted_op,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_cancel,
            TxRetryError::Cancelled { attempts: 0 }
        ));
        assert_eq!(backend.attempts, 0);
    }
}
