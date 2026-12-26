//! Pool-backed PostgreSQL ledger adapter implementing [`crate::port::LedgerStore`].

use svrkit_core::EpochMs;
use svrkit_core::RetryClass;
use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_postgres::classify_sqlx_error;
use svrkit_postgres::sqlx::PgPool;

use crate::hold::LedgerHold;
use crate::journal::{
    JournalDraft, LedgerAccount, NewLedgerAccount, PostJournalOutcome, PostedJournal,
};
use crate::port::{LedgerStore, LedgerStoreError};

use super::store::{PgLedgerError, PgLedgerStore};

impl From<PgLedgerError> for LedgerStoreError {
    fn from(err: PgLedgerError) -> Self {
        match err {
            PgLedgerError::Ledger(err) => Self::Ledger(err),
            PgLedgerError::Corrupt(fact) => Self::Corrupt(fact),
            PgLedgerError::Database(raw) => match classify_sqlx_error(&raw) {
                RetryClass::Transient => Self::unavailable(raw.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(raw.to_string())
                }
            },
        }
    }
}

/// Pool-backed PostgreSQL ledger adapter implementing [`LedgerStore`] with atomic per-operation
/// transactions.
#[derive(Debug, Clone)]
pub struct PgLedgerPoolStore {
    pool: PgPool,
    store: PgLedgerStore,
}

impl PgLedgerPoolStore {
    /// Wraps `pool` and schema-qualified `store` for atomic [`LedgerStore`] operations.
    #[must_use]
    pub const fn new(pool: PgPool, store: PgLedgerStore) -> Self {
        Self { pool, store }
    }
}

impl LedgerStore for PgLedgerPoolStore {
    async fn create_account(
        &self,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self.store.create_account(&mut tx, spec, now).await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self.store.load_account(&mut tx, account_id).await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }

    async fn load_journal(
        &self,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self.store.load_journal(&mut tx, journal_id).await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }

    async fn post_journal(
        &self,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self.store.post_journal(&mut tx, draft).await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }

    async fn reverse_journal(
        &self,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self
            .store
            .reverse_journal(&mut tx, original_journal_id, reversal_id, reversal_key, now)
            .await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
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
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self
            .store
            .place_hold(
                &mut tx, account_id, hold_id, hold_key, amount, expires_at, now,
            )
            .await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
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
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self
            .store
            .capture_hold(
                &mut tx,
                hold_id,
                capture_amount,
                counter_account_id,
                journal_id,
                journal_key,
                now,
            )
            .await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }

    async fn release_hold(
        &self,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgLedgerError::Database)?;
        let out = self
            .store
            .release_hold(&mut tx, hold_id, as_expired, now)
            .await?;
        tx.commit().await.map_err(PgLedgerError::Database)?;
        Ok(out)
    }
}
