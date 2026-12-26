//! Pool-backed SQLite/PostgreSQL ledger adapter implementing [`LedgerStore`].

use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_core::{ClassifyRetry as _, EpochMs, RetryClass};
use svrkit_db::Db;

use crate::hold::LedgerHold;
use crate::journal::{
    JournalDraft, LedgerAccount, NewLedgerAccount, PostJournalOutcome, PostedJournal,
};
use crate::port::{LedgerStore, LedgerStoreError};

use super::store::{SqlLedgerError, SqlLedgerStore};

impl From<SqlLedgerError> for LedgerStoreError {
    fn from(err: SqlLedgerError) -> Self {
        match err {
            SqlLedgerError::Ledger(err) => Self::Ledger(err),
            SqlLedgerError::Corrupt(fact) => Self::Corrupt(fact),
            SqlLedgerError::Db(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite/PostgreSQL ledger adapter implementing [`LedgerStore`].
#[derive(Debug, Clone)]
pub struct SqlLedgerPoolStore {
    db: Db,
}

impl SqlLedgerPoolStore {
    #[must_use]
    pub const fn new(db: Db) -> Self {
        Self { db }
    }
}

impl LedgerStore for SqlLedgerPoolStore {
    async fn create_account(
        &self,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, LedgerStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let acct = SqlLedgerStore::create_account(&mut tx, spec, now).await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(acct)
    }

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, LedgerStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlLedgerError::from)?;
        Ok(SqlLedgerStore::load_account(&mut tx, account_id).await?)
    }

    async fn load_journal(
        &self,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, LedgerStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlLedgerError::from)?;
        Ok(SqlLedgerStore::load_journal(&mut tx, journal_id).await?)
    }

    async fn post_journal(
        &self,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let out = SqlLedgerStore::post_journal(&mut tx, draft).await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(out)
    }

    async fn reverse_journal(
        &self,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let out = SqlLedgerStore::reverse_journal(
            &mut tx,
            original_journal_id,
            reversal_id,
            reversal_key,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(out)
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
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let hold = SqlLedgerStore::place_hold(
            &mut tx, account_id, hold_id, hold_key, amount, expires_at, now,
        )
        .await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(hold)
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
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let out = SqlLedgerStore::capture_hold(
            &mut tx,
            hold_id,
            capture_amount,
            counter_account_id,
            journal_id,
            journal_key,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(out)
    }

    async fn release_hold(
        &self,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlLedgerError::from)?;
        let hold = SqlLedgerStore::release_hold(&mut tx, hold_id, as_expired, now).await?;
        tx.commit().await.map_err(SqlLedgerError::from)?;
        Ok(hold)
    }
}
