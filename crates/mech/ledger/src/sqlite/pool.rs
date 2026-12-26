//! Pool-backed SQLite ledger adapter implementing [`crate::port::LedgerStore`].

use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_core::{ClassifyRetry as _, EpochMs, RetryClass};
use svrkit_sqlite::SqlitePool;

use crate::hold::LedgerHold;
use crate::journal::{
    JournalDraft, LedgerAccount, NewLedgerAccount, PostJournalOutcome, PostedJournal,
};
use crate::port::{LedgerStore, LedgerStoreError};

use super::store::{SqliteLedgerError, SqliteLedgerStore};

impl From<SqliteLedgerError> for LedgerStoreError {
    fn from(err: SqliteLedgerError) -> Self {
        match err {
            SqliteLedgerError::Ledger(err) => Self::Ledger(err),
            SqliteLedgerError::Corrupt(fact) => Self::Corrupt(fact),
            SqliteLedgerError::Sqlite(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite ledger adapter implementing [`LedgerStore`] with atomic per-operation
/// transactions.
#[derive(Debug, Clone)]
pub struct SqliteLedgerPoolStore {
    pool: SqlitePool,
}

impl SqliteLedgerPoolStore {
    /// Wraps `pool` for atomic [`LedgerStore`] operations.
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl LedgerStore for SqliteLedgerPoolStore {
    async fn create_account(
        &self,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, LedgerStoreError> {
        let spec = spec.clone();
        self.pool
            .write_tx_async(move |tx| SqliteLedgerStore::create_account(tx, &spec, now))
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, LedgerStoreError> {
        let id = account_id.to_owned();
        self.pool
            .read_tx_async(move |tx| SqliteLedgerStore::load_account(tx, &id))
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn load_journal(
        &self,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, LedgerStoreError> {
        let id = journal_id.to_owned();
        self.pool
            .read_tx_async(move |tx| SqliteLedgerStore::load_journal(tx, &id))
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn post_journal(
        &self,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let draft = draft.clone();
        self.pool
            .write_tx_async(move |tx| SqliteLedgerStore::post_journal(tx, &draft))
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn reverse_journal(
        &self,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let orig = original_journal_id.to_owned();
        let rev_id = reversal_id.to_owned();
        let rev_key = reversal_key.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqliteLedgerStore::reverse_journal(tx, &orig, &rev_id, &rev_key, now)
            })
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn place_hold(
        &self,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let acct = account_id.to_owned();
        let hid = hold_id.to_owned();
        let hkey = hold_key.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqliteLedgerStore::place_hold(tx, &acct, &hid, &hkey, amount, expires_at, now)
            })
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn capture_hold(
        &self,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> Result<(LedgerHold, PostedJournal), LedgerStoreError> {
        let hid = hold_id.to_owned();
        let counter = counter_account_id.to_owned();
        let jid = journal_id.to_owned();
        let jkey = journal_key.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqliteLedgerStore::capture_hold(
                    tx,
                    &hid,
                    capture_amount,
                    &counter,
                    &jid,
                    &jkey,
                    now,
                )
            })
            .await
            .map_err(LedgerStoreError::from)
    }

    async fn release_hold(
        &self,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let hid = hold_id.to_owned();
        self.pool
            .write_tx_async(move |tx| SqliteLedgerStore::release_hold(tx, &hid, as_expired, now))
            .await
            .map_err(LedgerStoreError::from)
    }
}
