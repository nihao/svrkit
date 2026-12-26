//! Atomic storage port for `svrkit-ledger` double-entry accounts, immutable journals, and holds.

use core::future::Future;

use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, ErrorKind, RetryClass,
    contains_corrupt_fact,
};

use crate::hold::LedgerHold;
use crate::journal::{
    JournalDraft, LedgerAccount, LedgerError, NewLedgerAccount, PostJournalOutcome, PostedJournal,
};

/// Protocol-agnostic error returned by [`LedgerStore`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum LedgerStoreError {
    #[error("{0}")]
    Ledger(#[from] LedgerError),
    #[error("corrupt ledger persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("ledger store temporarily unavailable: {message}")]
    Unavailable { message: String },
    #[error("ledger store internal error: {message}")]
    Internal { message: String },
}

impl LedgerStoreError {
    /// Constructs a transient storage unavailability error.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Constructs a permanent internal storage error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl From<LedgerStoreError> for ApplicationError {
    fn from(err: LedgerStoreError) -> Self {
        match err {
            LedgerStoreError::Ledger(err) => Self::from(err),
            LedgerStoreError::Corrupt(fact) => Self::corrupt_fact(fact),
            LedgerStoreError::Unavailable { .. } => Self::unavailable(
                "LEDGER_STORE_UNAVAILABLE",
                "Ledger store temporarily unavailable",
            )
            .with_source(err),
            LedgerStoreError::Internal { .. } => Self::new(
                ErrorKind::Internal,
                "LEDGER_STORE_ERROR",
                "Ledger store error",
            )
            .with_source(err),
        }
    }
}

impl ClassifyRetry for LedgerStoreError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Unavailable { .. } => RetryClass::Transient,
            Self::Ledger(_) | Self::Corrupt(_) | Self::Internal { .. } => RetryClass::Permanent,
        }
    }
}

/// Atomic persistence port for double-entry ledger accounts, journals, reversals, and holds.
pub trait LedgerStore: Send + Sync {
    /// Creates a new ledger account with zero balance and zero holds.
    fn create_account(
        &self,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> impl Future<Output = Result<LedgerAccount, LedgerStoreError>> + Send;

    /// Loads a ledger account by `account_id`.
    fn load_account(
        &self,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<LedgerAccount>, LedgerStoreError>> + Send;

    /// Loads an immutable posted journal by `journal_id`.
    fn load_journal(
        &self,
        journal_id: &str,
    ) -> impl Future<Output = Result<Option<PostedJournal>, LedgerStoreError>> + Send;

    /// Atomically and idempotently posts a balanced double-entry journal.
    fn post_journal(
        &self,
        draft: &JournalDraft,
    ) -> impl Future<Output = Result<PostJournalOutcome, LedgerStoreError>> + Send;

    /// Atomically reverses an existing journal by posting opposite-direction entries.
    fn reverse_journal(
        &self,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> impl Future<Output = Result<PostJournalOutcome, LedgerStoreError>> + Send;

    /// Atomically and idempotently places a balance hold keyed by `hold_key`.
    fn place_hold(
        &self,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> impl Future<Output = Result<LedgerHold, LedgerStoreError>> + Send;

    /// Atomically captures `capture_amount` from an active hold into `counter_account_id`.
    fn capture_hold(
        &self,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> impl Future<Output = Result<(LedgerHold, PostedJournal), LedgerStoreError>> + Send;

    /// Atomically releases (or expires) an active hold, restoring `held_minor`.
    fn release_hold(
        &self,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> impl Future<Output = Result<LedgerHold, LedgerStoreError>> + Send;
}
