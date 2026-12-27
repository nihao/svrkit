//! Blanket [`PgLedgerTxExt`] capability-inverted PostgreSQL repository for `svrkit-ledger`.
//!
//! - Single-query ascending `account_id` locking (`WHERE account_id = ANY($1) ORDER BY account_id ASC FOR UPDATE`).
//! - Zero N+1 SQL loops: batch entry insertion and batch account balance/hold updates via `UNNEST(...)`.
//! - Monotonic timestamps via `GREATEST(updated_at, $now)`.
//! - Atomic `INSERT ... ON CONFLICT DO NOTHING` + readback preventing `READ COMMITTED` `23505` races.

use std::collections::{BTreeMap, BTreeSet};

use rust_decimal::Decimal;
use sqlx::PgConnection;
use sqlx::types::Json as SqlxJson;
use svrkit_core::money::CurrencyCode;
use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, EpochMs, RetryClass, SafeDiagnosticError,
    contains_corrupt_fact,
};
use svrkit_pg::{PgError, PgSchema, PgTimestamptz, PgTxEnv};
use uuid::Uuid;

use crate::hold::{
    HoldError, HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold, plan_capture_hold, plan_expire_due_hold,
    plan_place_hold, plan_release_hold,
};
use crate::journal::{
    AccountBalancePolicy, EntryDirection, JournalDraft, JournalError, LEDGER_ACCOUNTS_TABLE,
    LEDGER_ENTRIES_TABLE, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerAmount, NewLedgerAccount,
    NormalBalance, PostJournalOutcome, PostedJournal, PostingLine, ValidatedJournal,
    build_reversal_draft, validate_journal,
};

/// Errors produced by [`PgLedgerRepo`] PostgreSQL operations.
#[derive(Debug, thiserror::Error)]
pub enum PgLedgerError {
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Hold(#[from] HoldError),
    #[error("corrupt ledger persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error(transparent)]
    Pg(#[from] PgError),
}

impl SafeDiagnosticError for PgLedgerError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Journal(_) | Self::Hold(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Pg(pg) => pg.retry_class(phase),
        }
    }
}

impl From<PgLedgerError> for ApplicationError {
    fn from(err: PgLedgerError) -> Self {
        match err {
            PgLedgerError::Journal(e) => e.into(),
            PgLedgerError::Hold(e) => e.into(),
            PgLedgerError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgLedgerError::Pg(pg) => pg.into(),
        }
    }
}

/// Blanket PostgreSQL extension trait adding `tx.ledger()` to every [`PgTxEnv`] implementation.
pub trait PgLedgerTxExt: PgTxEnv {
    /// Returns a transaction-scoped ledger repository borrowing this transaction environment.
    fn ledger(&mut self) -> PgLedgerRepo<'_, Self> {
        PgLedgerRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgLedgerTxExt for T {}

/// Transaction-scoped PostgreSQL repository for double-entry accounts, journals, and holds.
pub struct PgLedgerRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

type AccountRow = (
    Uuid,
    String,
    String,
    String,
    Decimal,
    Decimal,
    i64,
    PgTimestamptz,
    PgTimestamptz,
);

type JournalHeaderRow = (
    Uuid,
    String,
    String,
    Option<Uuid>,
    SqlxJson<serde_json::Value>,
    PgTimestamptz,
);

type EntryRow = (Uuid, String, Decimal, Option<String>);

type HoldRow = (
    Uuid,
    String,
    Uuid,
    String,
    Decimal,
    Decimal,
    Decimal,
    String,
    Option<String>,
    Option<PgTimestamptz>,
    PgTimestamptz,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgLedgerRepo<'_, E> {
    /// Opens a new zero-balance ledger account using a UUIDv7 from `PgTxEnv::id_generator()`.
    pub async fn open_account(
        &mut self,
        currency: CurrencyCode,
        normal_balance: NormalBalance,
        balance_policy: AccountBalancePolicy,
    ) -> Result<LedgerAccount, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let account_id = self.env.id_generator().next_uuid_v7(now);
        let spec = NewLedgerAccount::new(account_id, currency, normal_balance, balance_policy);
        self.create_account(&spec).await
    }

    /// Creates a new zero-balance ledger account from `spec` using `PgTxEnv::clock()`.
    pub async fn create_account(
        &mut self,
        spec: &NewLedgerAccount,
    ) -> Result<LedgerAccount, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        let sql = format!(
            "INSERT INTO {accounts_tbl} (\
                account_id, currency, normal_balance, balance_policy, \
                balance, held, version, created_at, updated_at\
             ) VALUES ($1, $2, $3, $4, 0, 0, 1, $5, $5) \
             ON CONFLICT (account_id) DO NOTHING \
             RETURNING account_id"
        );
        let inserted: Option<Uuid> = sqlx::query_scalar(&sql)
            .bind(spec.account_id())
            .bind(spec.currency().as_str())
            .bind(spec.normal_balance().as_str())
            .bind(spec.balance_policy().as_str())
            .bind(now_pg)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if inserted.is_none() {
            return Err(PgLedgerError::Journal(JournalError::AccountAlreadyExists {
                account_id: spec.account_id(),
            }));
        }
        Ok(LedgerAccount::new_zero(spec, now))
    }

    /// Loads a [`LedgerAccount`] by `account_id`, failing closed on corrupt persisted rows.
    pub async fn load_account(
        &mut self,
        account_id: Uuid,
    ) -> Result<Option<LedgerAccount>, PgLedgerError> {
        let schema = self.env.default_schema().clone();
        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT account_id, currency, normal_balance, balance_policy, \
                    balance, held, version, created_at, updated_at \
             FROM {accounts_tbl} \
             WHERE account_id = $1"
        );
        let row: Option<AccountRow> = sqlx::query_as(&sql)
            .bind(account_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_account_row).transpose()
    }

    /// Loads an immutable [`PostedJournal`] by `journal_id`.
    pub async fn load_journal(
        &mut self,
        journal_id: Uuid,
    ) -> Result<Option<PostedJournal>, PgLedgerError> {
        let schema = self.env.default_schema().clone();
        load_journal_by_id(self.env.conn(), &schema, journal_id).await
    }

    /// Loads an immutable [`PostedJournal`] by idempotency `journal_key`.
    pub async fn load_journal_by_key(
        &mut self,
        journal_key: &str,
    ) -> Result<Option<PostedJournal>, PgLedgerError> {
        let schema = self.env.default_schema().clone();
        let journals_tbl = schema
            .qualify_table(LEDGER_JOURNALS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT journal_id, journal_key, currency, reverses_journal_id, metadata, occurred_at \
             FROM {journals_tbl} \
             WHERE journal_key = $1"
        );
        let row: Option<JournalHeaderRow> = sqlx::query_as(&sql)
            .bind(journal_key)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        match row {
            Some(header) => Ok(Some(
                hydrate_journal(self.env.conn(), &schema, header).await?,
            )),
            None => Ok(None),
        }
    }

    /// Loads a [`LedgerHold`] by `hold_id`.
    pub async fn load_hold(&mut self, hold_id: Uuid) -> Result<Option<LedgerHold>, PgLedgerError> {
        let schema = self.env.default_schema().clone();
        let holds_tbl = schema
            .qualify_table(LEDGER_HOLDS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT hold_id, hold_key, account_id, currency, amount, \
                    captured_amount, released_amount, status, capture_journal_key, \
                    expires_at, created_at, updated_at \
             FROM {holds_tbl} \
             WHERE hold_id = $1"
        );
        let row: Option<HoldRow> = sqlx::query_as(&sql)
            .bind(hold_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_hold_row).transpose()
    }

    /// Idempotently posts a double-entry journal, locking all referenced accounts in deterministic
    /// ascending order in 1 single query and batch-writing entries and balance updates via `UNNEST`.
    pub async fn post_journal(
        &mut self,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let validated = validate_journal(draft)?;
        let schema = self.env.default_schema().clone();
        let accounts =
            lock_accounts_sorted(self.env.conn(), &schema, validated.locked_account_ids()).await?;
        post_validated_journal_locked(
            self.env.conn(),
            &schema,
            &validated,
            &accounts,
            draft.occurred_at(),
        )
        .await
    }

    /// Immutably reverses a posted journal (generating a UUIDv7 reversal ID via
    /// `PgTxEnv::id_generator()`), forbidding reversal-of-reversal and handling duplicate
    /// concurrent reversals without `23505` races.
    pub async fn reverse_journal(
        &mut self,
        original_journal_id: Uuid,
        reversal_key: &str,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let reversal_id = self.env.id_generator().next_uuid_v7(now);
        self.reverse_journal_with_id(original_journal_id, reversal_id, reversal_key)
            .await
    }

    /// Immutably reverses a posted journal using an explicit `reversal_id`.
    pub async fn reverse_journal_with_id(
        &mut self,
        original_journal_id: Uuid,
        reversal_id: Uuid,
        reversal_key: &str,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let Some(original) = self.load_journal(original_journal_id).await? else {
            return Err(PgLedgerError::Journal(JournalError::JournalNotFound {
                journal_id: original_journal_id,
            }));
        };
        let rev_draft = build_reversal_draft(&original, reversal_id, reversal_key, now)?;
        self.post_journal(&rev_draft).await
    }

    /// Idempotently places a balance hold on `account_id` keyed by `hold_key`, generating a UUIDv7
    /// `hold_id` via `PgTxEnv::id_generator()`.
    pub async fn place_hold(
        &mut self,
        account_id: Uuid,
        hold_key: &str,
        amount: impl Into<LedgerAmount>,
        expires_at: Option<EpochMs>,
    ) -> Result<LedgerHold, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let hold_id = self.env.id_generator().next_uuid_v7(now);
        self.place_hold_with_id(account_id, hold_id, hold_key, amount, expires_at)
            .await
    }

    /// Idempotently places a balance hold on `account_id` using an explicit `hold_id`.
    pub async fn place_hold_with_id(
        &mut self,
        account_id: Uuid,
        hold_id: Uuid,
        hold_key: &str,
        amount: impl Into<LedgerAmount>,
        expires_at: Option<EpochMs>,
    ) -> Result<LedgerHold, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let amount = amount.into();
        let schema = self.env.default_schema().clone();
        let accounts = lock_accounts_sorted(self.env.conn(), &schema, &[account_id]).await?;
        let Some(account) = accounts.get(&account_id) else {
            return Err(PgLedgerError::Journal(JournalError::AccountNotFound {
                account_id,
            }));
        };

        let transition = match plan_place_hold(account, hold_id, hold_key, amount, expires_at, now)
        {
            Ok(tr) => tr,
            Err(HoldError::Journal(JournalError::InsufficientAvailableFunds { .. })) => {
                if let Some(existing) = load_hold_by_key(self.env.conn(), &schema, hold_key).await?
                {
                    if existing.account_id() == account_id
                        && existing.amount() == amount
                        && existing.expires_at() == expires_at
                    {
                        return Ok(existing);
                    }
                    return Err(PgLedgerError::Hold(HoldError::IdempotencyConflict {
                        key: hold_key.to_owned(),
                    }));
                }
                return Err(PgLedgerError::Hold(HoldError::Journal(
                    JournalError::InsufficientAvailableFunds { account_id },
                )));
            }
            Err(err) => return Err(PgLedgerError::Hold(err)),
        };

        let holds_tbl = schema
            .qualify_table(LEDGER_HOLDS_TABLE)
            .map_err(PgError::from)?;
        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;
        let hold = transition.hold();
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        let insert_sql = format!(
            "INSERT INTO {holds_tbl} (\
                hold_id, hold_key, account_id, currency, amount, \
                captured_amount, released_amount, status, capture_journal_key, \
                expires_at, created_at, updated_at\
             ) VALUES ($1, $2, $3, $4, $5, 0, 0, 'active', NULL, $6, $7, $7) \
             ON CONFLICT DO NOTHING \
             RETURNING hold_id"
        );
        let inserted: Option<Uuid> = sqlx::query_scalar(&insert_sql)
            .bind(hold.hold_id())
            .bind(hold.hold_key())
            .bind(hold.account_id())
            .bind(hold.currency().as_str())
            .bind(hold.amount().as_decimal())
            .bind(hold.expires_at().map(PgTimestamptz::from_epoch_ms))
            .bind(now_pg)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if inserted.is_none() {
            if let Some(existing) = load_hold_by_key(self.env.conn(), &schema, hold_key).await? {
                if existing.account_id() == account_id
                    && existing.amount() == amount
                    && existing.expires_at() == expires_at
                {
                    return Ok(existing);
                }
                return Err(PgLedgerError::Hold(HoldError::IdempotencyConflict {
                    key: hold_key.to_owned(),
                }));
            }
            return Err(PgLedgerError::Hold(HoldError::IdempotencyConflict {
                key: hold_id.to_string(),
            }));
        }

        let update_acct_sql = format!(
            "UPDATE {accounts_tbl} \
             SET held = $1, version = version + 1, updated_at = GREATEST(updated_at, $2) \
             WHERE account_id = $3"
        );
        sqlx::query(&update_acct_sql)
            .bind(transition.next_held().as_decimal())
            .bind(now_pg)
            .bind(account_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(hold.clone())
    }

    /// Atomically captures `capture_amount` (`<= hold.amount`) from an active non-expired hold
    /// into `counter_account_id`, releasing any uncaptured remainder and posting the balanced
    /// journal. Replaying with the matching `journal_key` and `capture_amount` is idempotent.
    pub async fn capture_hold(
        &mut self,
        hold_id: Uuid,
        capture_amount: impl Into<LedgerAmount>,
        counter_account_id: Uuid,
        journal_key: &str,
    ) -> Result<(LedgerHold, PostedJournal), PgLedgerError> {
        let now = self.env.clock().now_ms();
        let journal_id = self.env.id_generator().next_uuid_v7(now);
        self.capture_hold_with_journal_id(
            hold_id,
            capture_amount,
            counter_account_id,
            journal_id,
            journal_key,
        )
        .await
    }

    /// Atomically captures `capture_amount` from `hold_id` using an explicit `journal_id`.
    pub async fn capture_hold_with_journal_id(
        &mut self,
        hold_id: Uuid,
        capture_amount: impl Into<LedgerAmount>,
        counter_account_id: Uuid,
        journal_id: Uuid,
        journal_key: &str,
    ) -> Result<(LedgerHold, PostedJournal), PgLedgerError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let Some(hold) = lock_hold_for_update(self.env.conn(), &schema, hold_id).await? else {
            return Err(PgLedgerError::Hold(HoldError::HoldNotFound { hold_id }));
        };

        let mut sorted_ids = vec![hold.account_id(), counter_account_id];
        sorted_ids.sort();
        sorted_ids.dedup();
        let mut accounts = lock_accounts_sorted(self.env.conn(), &schema, &sorted_ids).await?;
        let Some(held_account) = accounts.get(&hold.account_id()).cloned() else {
            return Err(PgLedgerError::Journal(JournalError::AccountNotFound {
                account_id: hold.account_id(),
            }));
        };
        let Some(counter_account) = accounts.get(&counter_account_id).cloned() else {
            return Err(PgLedgerError::Journal(JournalError::AccountNotFound {
                account_id: counter_account_id,
            }));
        };

        let transition = plan_capture_hold(
            &hold,
            &held_account,
            &counter_account,
            capture_amount,
            journal_id,
            journal_key,
            now,
        )?;

        if transition.is_replayed() {
            let existing_journal =
                self.load_journal_by_key(journal_key)
                    .await?
                    .ok_or_else(|| {
                        DataIntegrityError::new(
                            LEDGER_JOURNALS_TABLE,
                            "journal_key",
                            "captured hold references missing capture journal",
                        )
                    })?;
            return Ok((hold, existing_journal));
        }

        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;
        let holds_tbl = schema
            .qualify_table(LEDGER_HOLDS_TABLE)
            .map_err(PgError::from)?;
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        // Release hold reservation on held_account before debiting balance so
        // `balance - held >= 0` check constraint stays satisfied continuously.
        let update_held_sql = format!(
            "UPDATE {accounts_tbl} \
             SET held = $1, version = version + 1, updated_at = GREATEST(updated_at, $2) \
             WHERE account_id = $3"
        );
        sqlx::query(&update_held_sql)
            .bind(transition.next_held().as_decimal())
            .bind(now_pg)
            .bind(held_account.account_id())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        accounts.insert(
            held_account.account_id(),
            transition.next_held_account().clone(),
        );
        let posted = post_validated_journal_locked(
            self.env.conn(),
            &schema,
            transition.journal(),
            &accounts,
            now,
        )
        .await?;

        let update_hold_sql = format!(
            "UPDATE {holds_tbl} \
             SET status = $1, captured_amount = $2, released_amount = $3, \
                 capture_journal_key = $4, updated_at = GREATEST(updated_at, $5) \
             WHERE hold_id = $6"
        );
        sqlx::query(&update_hold_sql)
            .bind(transition.next_hold().status().as_str())
            .bind(transition.next_hold().captured_amount().as_decimal())
            .bind(transition.next_hold().released_amount().as_decimal())
            .bind(transition.next_hold().capture_journal_key())
            .bind(now_pg)
            .bind(hold_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok((transition.next_hold().clone(), posted.journal().clone()))
    }

    /// Explicitly releases an active hold, returning its reserved amount to available balance.
    pub async fn release_hold(&mut self, hold_id: Uuid) -> Result<LedgerHold, PgLedgerError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let Some(hold) = lock_hold_for_update(self.env.conn(), &schema, hold_id).await? else {
            return Err(PgLedgerError::Hold(HoldError::HoldNotFound { hold_id }));
        };
        let accounts = lock_accounts_sorted(self.env.conn(), &schema, &[hold.account_id()]).await?;
        let Some(held_account) = accounts.get(&hold.account_id()) else {
            return Err(PgLedgerError::Journal(JournalError::AccountNotFound {
                account_id: hold.account_id(),
            }));
        };
        let transition = plan_release_hold(&hold, held_account, now)?;

        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;
        let holds_tbl = schema
            .qualify_table(LEDGER_HOLDS_TABLE)
            .map_err(PgError::from)?;
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        let update_acct_sql = format!(
            "UPDATE {accounts_tbl} \
             SET held = $1, version = version + 1, updated_at = GREATEST(updated_at, $2) \
             WHERE account_id = $3"
        );
        sqlx::query(&update_acct_sql)
            .bind(transition.next_held().as_decimal())
            .bind(now_pg)
            .bind(held_account.account_id())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let update_hold_sql = format!(
            "UPDATE {holds_tbl} \
             SET status = $1, captured_amount = 0, released_amount = $2, \
                 updated_at = GREATEST(updated_at, $3) \
             WHERE hold_id = $4"
        );
        sqlx::query(&update_hold_sql)
            .bind(transition.next_hold().status().as_str())
            .bind(transition.next_hold().released_amount().as_decimal())
            .bind(now_pg)
            .bind(hold_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(transition.next_hold().clone())
    }

    /// Expires up to `limit` active holds with `expires_at <= now` using partial index
    /// `idx_ledger_holds_active_expires` (`FOR UPDATE SKIP LOCKED`), returning reserved funds
    /// in 1 batch account `UNNEST` update and 1 batch hold `UNNEST` update.
    pub async fn expire_due_holds(&mut self, limit: u32) -> Result<Vec<LedgerHold>, PgLedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = self.env.clock().now_ms();
        let now_pg = PgTimestamptz::from_epoch_ms(now);
        let schema = self.env.default_schema().clone();
        let holds_tbl = schema
            .qualify_table(LEDGER_HOLDS_TABLE)
            .map_err(PgError::from)?;
        let accounts_tbl = schema
            .qualify_table(LEDGER_ACCOUNTS_TABLE)
            .map_err(PgError::from)?;

        let select_due_sql = format!(
            "SELECT hold_id, hold_key, account_id, currency, amount, \
                    captured_amount, released_amount, status, capture_journal_key, \
                    expires_at, created_at, updated_at \
             FROM {holds_tbl} \
             WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= $1 \
             ORDER BY expires_at ASC, hold_id ASC \
             LIMIT $2 \
             FOR UPDATE SKIP LOCKED"
        );
        let rows: Vec<HoldRow> = sqlx::query_as(&select_due_sql)
            .bind(now_pg)
            .bind(i64::from(limit))
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let mut due_holds = Vec::with_capacity(rows.len());
        let mut account_id_set = BTreeSet::new();
        for row in rows {
            let hold = decode_hold_row(row)?;
            account_id_set.insert(hold.account_id());
            due_holds.push(hold);
        }

        let sorted_account_ids: Vec<Uuid> = account_id_set.into_iter().collect();
        let mut accounts =
            lock_accounts_sorted(self.env.conn(), &schema, &sorted_account_ids).await?;

        let mut expired_holds = Vec::with_capacity(due_holds.len());
        let mut touched_accounts: BTreeMap<Uuid, LedgerAmount> = BTreeMap::new();
        for hold in &due_holds {
            let Some(acct) = accounts.get(&hold.account_id()).cloned() else {
                return Err(PgLedgerError::Journal(JournalError::AccountNotFound {
                    account_id: hold.account_id(),
                }));
            };
            let tr = plan_expire_due_hold(hold, &acct, now)?;
            accounts.insert(hold.account_id(), tr.next_account().clone());
            touched_accounts.insert(hold.account_id(), tr.next_held());
            expired_holds.push(tr.next_hold().clone());
        }

        // Batch update all affected accounts via UNNEST.
        let acct_ids: Vec<Uuid> = touched_accounts.keys().copied().collect();
        let acct_helds: Vec<Decimal> = touched_accounts.values().map(|v| v.as_decimal()).collect();
        let batch_acct_sql = format!(
            "UPDATE {accounts_tbl} AS a \
             SET held = u.next_held, \
                 version = a.version + 1, \
                 updated_at = GREATEST(a.updated_at, $1) \
             FROM pg_catalog.unnest($2::uuid[], $3::numeric[]) AS u(account_id, next_held) \
             WHERE a.account_id = u.account_id"
        );
        sqlx::query(&batch_acct_sql)
            .bind(now_pg)
            .bind(&acct_ids)
            .bind(&acct_helds)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        // Batch update all expired holds via UNNEST.
        let hold_ids: Vec<Uuid> = expired_holds.iter().map(LedgerHold::hold_id).collect();
        let released_amts: Vec<Decimal> = expired_holds
            .iter()
            .map(|h| h.released_amount().as_decimal())
            .collect();
        let batch_hold_sql = format!(
            "UPDATE {holds_tbl} AS h \
             SET status = 'expired', \
                 captured_amount = 0, \
                 released_amount = u.released_amount, \
                 updated_at = GREATEST(h.updated_at, $1) \
             FROM pg_catalog.unnest($2::uuid[], $3::numeric[]) AS u(hold_id, released_amount) \
             WHERE h.hold_id = u.hold_id"
        );
        sqlx::query(&batch_hold_sql)
            .bind(now_pg)
            .bind(&hold_ids)
            .bind(&released_amts)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(expired_holds)
    }
}

async fn post_validated_journal_locked(
    conn: &mut PgConnection,
    schema: &PgSchema,
    validated: &ValidatedJournal,
    accounts: &BTreeMap<Uuid, LedgerAccount>,
    now: EpochMs,
) -> Result<PostJournalOutcome, PgLedgerError> {
    let draft = validated.draft();
    let transitions = match validated.compute_account_transitions(accounts, now) {
        Ok(tr) => tr,
        Err(err) => {
            if let Some(outcome) = try_resolve_existing_journal_conflict(
                conn,
                schema,
                draft.journal_key(),
                draft.reverses_journal_id(),
                validated.payload_sha256(),
            )
            .await?
            {
                return Ok(outcome);
            }
            return Err(PgLedgerError::Journal(err));
        }
    };

    let journals_tbl = schema
        .qualify_table(LEDGER_JOURNALS_TABLE)
        .map_err(PgError::from)?;
    let entries_tbl = schema
        .qualify_table(LEDGER_ENTRIES_TABLE)
        .map_err(PgError::from)?;
    let accounts_tbl = schema
        .qualify_table(LEDGER_ACCOUNTS_TABLE)
        .map_err(PgError::from)?;
    let occurred_pg = PgTimestamptz::from_epoch_ms(draft.occurred_at());
    let now_pg = PgTimestamptz::from_epoch_ms(now);

    let insert_journal_sql = format!(
        "INSERT INTO {journals_tbl} (\
            journal_id, journal_key, currency, payload_sha256, \
            reverses_journal_id, metadata, occurred_at\
         ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT DO NOTHING \
         RETURNING journal_id"
    );
    let inserted: Option<Uuid> = sqlx::query_scalar(&insert_journal_sql)
        .bind(draft.journal_id())
        .bind(draft.journal_key())
        .bind(draft.currency().as_str())
        .bind(validated.payload_sha256())
        .bind(draft.reverses_journal_id())
        .bind(SqlxJson(draft.metadata().clone()))
        .bind(occurred_pg)
        .fetch_optional(&mut *conn)
        .await
        .map_err(PgError::Database)?;

    if inserted.is_none() {
        if let Some(outcome) = try_resolve_existing_journal_conflict(
            conn,
            schema,
            draft.journal_key(),
            draft.reverses_journal_id(),
            validated.payload_sha256(),
        )
        .await?
        {
            return Ok(outcome);
        }
        return Err(PgLedgerError::Journal(JournalError::IdempotencyConflict {
            key: draft.journal_id().to_string(),
        }));
    }

    // Batch insert all posting lines in 1 single UNNEST query.
    let line_count = draft.lines().len();
    let mut line_indices = Vec::with_capacity(line_count);
    let mut line_accounts = Vec::with_capacity(line_count);
    let mut line_dirs = Vec::with_capacity(line_count);
    let mut line_amounts = Vec::with_capacity(line_count);
    let mut line_memos: Vec<Option<String>> = Vec::with_capacity(line_count);
    for (idx, line) in draft.lines().iter().enumerate() {
        let line_idx = i32::try_from(idx).map_err(|_| {
            PgError::InvalidConfig("journal line_index exceeds PostgreSQL INTEGER".to_owned())
        })?;
        line_indices.push(line_idx);
        line_accounts.push(line.account_id());
        line_dirs.push(line.direction().as_str().to_owned());
        line_amounts.push(line.amount().as_decimal());
        line_memos.push(line.memo().map(str::to_owned));
    }

    let insert_entries_sql = format!(
        "INSERT INTO {entries_tbl} (journal_id, line_index, account_id, direction, amount, memo) \
         SELECT $1, u.line_index, u.account_id, u.direction, u.amount, u.memo \
         FROM pg_catalog.unnest($2::integer[], $3::uuid[], $4::text[], $5::numeric[], $6::text[]) \
              AS u(line_index, account_id, direction, amount, memo)"
    );
    sqlx::query(&insert_entries_sql)
        .bind(draft.journal_id())
        .bind(&line_indices)
        .bind(&line_accounts)
        .bind(&line_dirs)
        .bind(&line_amounts)
        .bind(&line_memos)
        .execute(&mut *conn)
        .await
        .map_err(PgError::Database)?;

    // Batch update all account balances in 1 single UNNEST query with monotonic updated_at.
    let upd_ids: Vec<Uuid> = transitions.iter().map(|t| t.account_id()).collect();
    let upd_balances: Vec<Decimal> = transitions
        .iter()
        .map(|t| t.next_balance().as_decimal())
        .collect();
    let update_accounts_sql = format!(
        "UPDATE {accounts_tbl} AS a \
         SET balance = u.next_balance, \
             version = a.version + 1, \
             updated_at = GREATEST(a.updated_at, $1) \
         FROM pg_catalog.unnest($2::uuid[], $3::numeric[]) AS u(account_id, next_balance) \
         WHERE a.account_id = u.account_id"
    );
    sqlx::query(&update_accounts_sql)
        .bind(now_pg)
        .bind(&upd_ids)
        .bind(&upd_balances)
        .execute(&mut *conn)
        .await
        .map_err(PgError::Database)?;

    Ok(PostJournalOutcome::Posted(PostedJournal::from_validated(
        validated,
    )))
}

async fn try_resolve_existing_journal_conflict(
    conn: &mut PgConnection,
    schema: &PgSchema,
    journal_key: &str,
    reverses_journal_id: Option<Uuid>,
    expected_sha256: &str,
) -> Result<Option<PostJournalOutcome>, PgLedgerError> {
    let journals_tbl = schema
        .qualify_table(LEDGER_JOURNALS_TABLE)
        .map_err(PgError::from)?;

    let by_key_sql =
        format!("SELECT journal_id, payload_sha256 FROM {journals_tbl} WHERE journal_key = $1");
    let existing_by_key: Option<(Uuid, String)> = sqlx::query_as(&by_key_sql)
        .bind(journal_key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(PgError::Database)?;
    if let Some((existing_id, existing_sha)) = existing_by_key {
        if existing_sha == expected_sha256 {
            let replayed = load_journal_by_id(conn, schema, existing_id)
                .await?
                .ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "journal header vanished inside transaction",
                    )
                })?;
            return Ok(Some(PostJournalOutcome::Replayed(replayed)));
        }
        return Err(PgLedgerError::Journal(JournalError::IdempotencyConflict {
            key: journal_key.to_owned(),
        }));
    }

    if let Some(orig_id) = reverses_journal_id {
        let by_rev_sql = format!(
            "SELECT journal_id, journal_key FROM {journals_tbl} WHERE reverses_journal_id = $1"
        );
        let existing_rev: Option<(Uuid, String)> = sqlx::query_as(&by_rev_sql)
            .bind(orig_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(PgError::Database)?;
        if let Some((rev_id, existing_key)) = existing_rev {
            if existing_key == journal_key {
                let replayed =
                    load_journal_by_id(conn, schema, rev_id)
                        .await?
                        .ok_or_else(|| {
                            DataIntegrityError::new(
                                LEDGER_JOURNALS_TABLE,
                                "journal_id",
                                "reversal journal vanished inside transaction",
                            )
                        })?;
                return Ok(Some(PostJournalOutcome::Replayed(replayed)));
            }
            return Err(PgLedgerError::Journal(
                JournalError::JournalAlreadyReversed {
                    journal_id: orig_id,
                },
            ));
        }
    }

    Ok(None)
}

async fn lock_accounts_sorted(
    conn: &mut PgConnection,
    schema: &PgSchema,
    account_ids: &[Uuid],
) -> Result<BTreeMap<Uuid, LedgerAccount>, PgLedgerError> {
    if account_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let accounts_tbl = schema
        .qualify_table(LEDGER_ACCOUNTS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT account_id, currency, normal_balance, balance_policy, \
                balance, held, version, created_at, updated_at \
         FROM {accounts_tbl} \
         WHERE account_id = ANY($1) \
         ORDER BY account_id ASC \
         FOR UPDATE"
    );
    let rows: Vec<AccountRow> = sqlx::query_as(&sql)
        .bind(account_ids)
        .fetch_all(conn)
        .await
        .map_err(PgError::Database)?;

    let mut out = BTreeMap::new();
    for row in rows {
        let acct = decode_account_row(row)?;
        out.insert(acct.account_id(), acct);
    }
    Ok(out)
}

async fn lock_hold_for_update(
    conn: &mut PgConnection,
    schema: &PgSchema,
    hold_id: Uuid,
) -> Result<Option<LedgerHold>, PgLedgerError> {
    let holds_tbl = schema
        .qualify_table(LEDGER_HOLDS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT hold_id, hold_key, account_id, currency, amount, \
                captured_amount, released_amount, status, capture_journal_key, \
                expires_at, created_at, updated_at \
         FROM {holds_tbl} \
         WHERE hold_id = $1 \
         FOR UPDATE"
    );
    let row: Option<HoldRow> = sqlx::query_as(&sql)
        .bind(hold_id)
        .fetch_optional(conn)
        .await
        .map_err(PgError::Database)?;
    row.map(decode_hold_row).transpose()
}

async fn load_hold_by_key(
    conn: &mut PgConnection,
    schema: &PgSchema,
    hold_key: &str,
) -> Result<Option<LedgerHold>, PgLedgerError> {
    let holds_tbl = schema
        .qualify_table(LEDGER_HOLDS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT hold_id, hold_key, account_id, currency, amount, \
                captured_amount, released_amount, status, capture_journal_key, \
                expires_at, created_at, updated_at \
         FROM {holds_tbl} \
         WHERE hold_key = $1"
    );
    let row: Option<HoldRow> = sqlx::query_as(&sql)
        .bind(hold_key)
        .fetch_optional(conn)
        .await
        .map_err(PgError::Database)?;
    row.map(decode_hold_row).transpose()
}

async fn load_journal_by_id(
    conn: &mut PgConnection,
    schema: &PgSchema,
    journal_id: Uuid,
) -> Result<Option<PostedJournal>, PgLedgerError> {
    let journals_tbl = schema
        .qualify_table(LEDGER_JOURNALS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT journal_id, journal_key, currency, reverses_journal_id, metadata, occurred_at \
         FROM {journals_tbl} \
         WHERE journal_id = $1"
    );
    let row: Option<JournalHeaderRow> = sqlx::query_as(&sql)
        .bind(journal_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(PgError::Database)?;
    match row {
        Some(header) => Ok(Some(hydrate_journal(conn, schema, header).await?)),
        None => Ok(None),
    }
}

async fn hydrate_journal(
    conn: &mut PgConnection,
    schema: &PgSchema,
    header: JournalHeaderRow,
) -> Result<PostedJournal, PgLedgerError> {
    let (
        journal_id,
        journal_key,
        currency_raw,
        reverses_journal_id,
        SqlxJson(metadata),
        occurred_at,
    ) = header;
    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(
            LEDGER_JOURNALS_TABLE,
            "currency",
            format!("invalid persisted currency `{currency_raw}`"),
        )
    })?;
    let entries_tbl = schema
        .qualify_table(LEDGER_ENTRIES_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT account_id, direction, amount, memo \
         FROM {entries_tbl} \
         WHERE journal_id = $1 \
         ORDER BY line_index ASC"
    );
    let rows: Vec<EntryRow> = sqlx::query_as(&sql)
        .bind(journal_id)
        .fetch_all(conn)
        .await
        .map_err(PgError::Database)?;

    let mut lines = Vec::with_capacity(rows.len());
    for (account_id, dir_raw, amount_dec, memo) in rows {
        let direction = EntryDirection::parse(&dir_raw).ok_or_else(|| {
            DataIntegrityError::new(
                LEDGER_ENTRIES_TABLE,
                "direction",
                format!("unknown persisted direction `{dir_raw}`"),
            )
        })?;
        let mut line = PostingLine::new(
            account_id,
            direction,
            LedgerAmount::from_decimal(amount_dec),
        )
        .map_err(|_| {
            DataIntegrityError::new(
                LEDGER_ENTRIES_TABLE,
                "amount",
                "invalid persisted posting line",
            )
        })?;
        if let Some(m) = memo {
            line = line.with_memo(m);
        }
        lines.push(line);
    }

    Ok(PostedJournal::try_from_persisted(
        journal_id,
        journal_key,
        currency,
        lines,
        reverses_journal_id,
        metadata,
        occurred_at.as_epoch_ms(),
    )?)
}

fn decode_account_row(row: AccountRow) -> Result<LedgerAccount, PgLedgerError> {
    let (
        account_id,
        currency_raw,
        normal_raw,
        policy_raw,
        balance,
        held,
        version_raw,
        created_at,
        updated_at,
    ) = row;
    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "currency",
            format!("invalid persisted currency `{currency_raw}`"),
        )
    })?;
    let normal_balance = NormalBalance::parse(&normal_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "normal_balance",
            format!("unknown persisted normal_balance `{normal_raw}`"),
        )
    })?;
    let balance_policy = AccountBalancePolicy::parse(&policy_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "balance_policy",
            format!("unknown persisted balance_policy `{policy_raw}`"),
        )
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "version",
            "negative persisted version",
        )
    })?;
    Ok(LedgerAccount::try_from_persisted(
        account_id,
        currency,
        normal_balance,
        balance_policy,
        LedgerAmount::from_decimal(balance),
        LedgerAmount::from_decimal(held),
        version,
        created_at.as_epoch_ms(),
        updated_at.as_epoch_ms(),
    )?)
}

fn decode_hold_row(row: HoldRow) -> Result<LedgerHold, PgLedgerError> {
    let (
        hold_id,
        hold_key,
        account_id,
        currency_raw,
        amount,
        captured_amount,
        released_amount,
        status_raw,
        capture_journal_key,
        expires_at,
        created_at,
        updated_at,
    ) = row;
    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "currency",
            format!("invalid persisted currency `{currency_raw}`"),
        )
    })?;
    let status = HoldStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "status",
            format!("unknown persisted hold status `{status_raw}`"),
        )
    })?;
    Ok(LedgerHold::try_from_persisted(
        hold_id,
        hold_key,
        account_id,
        currency,
        LedgerAmount::from_decimal(amount),
        LedgerAmount::from_decimal(captured_amount),
        LedgerAmount::from_decimal(released_amount),
        status,
        capture_journal_key,
        expires_at.map(PgTimestamptz::as_epoch_ms),
        created_at.as_epoch_ms(),
        updated_at.as_epoch_ms(),
    )?)
}
