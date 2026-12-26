//! In-transaction SQLite/PostgreSQL double-entry ledger store ([`SqlLedgerStore`]).

use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact,
};
use svrkit_db::{DbError, DbTx, Migration, query};

use crate::hold::{LedgerHold, plan_capture_hold, plan_place_hold, plan_release_hold};
use crate::journal::{
    JournalDraft, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerError, NewLedgerAccount,
    PostJournalOutcome, PostedJournal, ValidatedJournal, build_reversal_draft, validate_journal,
};

use super::codec::{
    decode_account_row, decode_hold_row, hydrate_journal, load_accounts_sorted_for_update,
    load_hold_by_key, load_hold_for_update,
};
use super::ddl::LEDGER_SCHEMA_DDL;

/// Protocol-agnostic errors returned by SQL ledger persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum SqlLedgerError {
    #[error("{0}")]
    Ledger(#[from] LedgerError),
    #[error("corrupt ledger persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQL ledger error: {0}")]
    Db(#[from] DbError),
}

impl From<SqlLedgerError> for ApplicationError {
    fn from(err: SqlLedgerError) -> Self {
        match err {
            SqlLedgerError::Ledger(err) => Self::from(err),
            SqlLedgerError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqlLedgerError::Db(err) => Self::from(err),
        }
    }
}

impl ClassifyRetry for SqlLedgerError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Ledger(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Db(err) => err.retry_class(),
        }
    }
}

/// In-transaction SQLite/PostgreSQL double-entry ledger store operating on `&mut DbTx<'_>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqlLedgerStore;

impl SqlLedgerStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        LEDGER_SCHEMA_DDL
    }

    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_ledger_tables", LEDGER_SCHEMA_DDL)
    }

    /// Creates a new ledger account with zero balance and zero holds.
    pub async fn create_account(
        tx: &mut DbTx<'_>,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, SqlLedgerError> {
        let res = query(
            "INSERT INTO ledger_accounts (
                account_id, currency, normal_balance, balance_policy,
                balance_minor, held_minor, version, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, $3, $4, 0, 0, 1, $5, $5)
             ON CONFLICT (account_id) DO NOTHING",
        )
        .bind(spec.account_id.as_str())
        .bind(spec.currency.as_str())
        .bind(spec.normal_balance.as_str())
        .bind(spec.balance_policy.as_str())
        .bind(now)
        .execute(tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(SqlLedgerError::Ledger(LedgerError::AccountAlreadyExists {
                account_id: spec.account_id.clone(),
            }));
        }
        Ok(LedgerAccount::new_zero(spec, now))
    }

    /// Loads a ledger account by ID, failing closed on corrupt persisted fields.
    pub async fn load_account(
        tx: &mut DbTx<'_>,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, SqlLedgerError> {
        let row = query(
            "SELECT account_id, currency, normal_balance, balance_policy,
                    balance_minor, held_minor, version, created_at_ms, updated_at_ms
             FROM ledger_accounts
             WHERE account_id = $1",
        )
        .bind(account_id)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_account_row).transpose()
    }

    /// Loads an immutable posted journal by `journal_id`.
    pub async fn load_journal(
        tx: &mut DbTx<'_>,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, SqlLedgerError> {
        let row = query(
            "SELECT journal_id, journal_key, currency, reverses_journal_id, metadata_json, occurred_at_ms
             FROM ledger_journals
             WHERE journal_id = $1",
        )
        .bind(journal_id)
        .fetch_optional(tx)
        .await?;
        let Some(header) = row else {
            return Ok(None);
        };
        Ok(Some(hydrate_journal(tx, &header).await?))
    }

    /// Idempotently posts a double-entry journal, locking accounts in deterministic ascending
    /// `account_id` order.
    pub async fn post_journal(
        tx: &mut DbTx<'_>,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, SqlLedgerError> {
        let validated = validate_journal(draft)?;
        Self::post_validated_journal(tx, &validated).await
    }

    /// Reverses a previously posted journal immutably by posting opposite-direction entries.
    pub async fn reverse_journal(
        tx: &mut DbTx<'_>,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, SqlLedgerError> {
        let Some(original) = Self::load_journal(tx, original_journal_id).await? else {
            return Err(SqlLedgerError::Ledger(LedgerError::JournalNotFound {
                journal_id: original_journal_id.to_owned(),
            }));
        };
        let existing_rev = query(
            "SELECT journal_id, journal_key FROM ledger_journals WHERE reverses_journal_id = $1",
        )
        .bind(original_journal_id)
        .fetch_optional(tx)
        .await?;
        if let Some(row) = existing_rev {
            let rev_id: String = row.try_get("journal_id")?;
            let existing_key: String = row.try_get("journal_key")?;
            if existing_key == reversal_key {
                let replayed = Self::load_journal(tx, &rev_id).await?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "reversal row disappeared inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(SqlLedgerError::Ledger(
                LedgerError::JournalAlreadyReversed {
                    journal_id: original_journal_id.to_owned(),
                },
            ));
        }

        let rev_draft = build_reversal_draft(&original, reversal_id, reversal_key, now)?;
        Self::post_journal(tx, &rev_draft).await
    }

    /// Idempotently places a balance hold on `account_id` keyed by `hold_key`.
    pub async fn place_hold(
        tx: &mut DbTx<'_>,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> Result<LedgerHold, SqlLedgerError> {
        if let Some(existing) = load_hold_by_key(tx, hold_key).await? {
            if existing.account_id() == account_id && existing.amount() == amount {
                return Ok(existing);
            }
            return Err(SqlLedgerError::Ledger(LedgerError::IdempotencyConflict {
                key: hold_key.to_owned(),
            }));
        }

        let accounts = load_accounts_sorted_for_update(tx, &[account_id.to_owned()]).await?;
        let Some(account) = accounts.get(account_id) else {
            return Err(SqlLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: account_id.to_owned(),
            }));
        };
        let plan = plan_place_hold(account, hold_id, hold_key, amount, expires_at, now)?;

        query(
            "UPDATE ledger_accounts
             SET held_minor = $1, version = version + 1, updated_at_ms = $2
             WHERE account_id = $3",
        )
        .bind(plan.next_held_minor)
        .bind(now)
        .bind(account.account_id())
        .execute(tx)
        .await?;

        query(
            "INSERT INTO ledger_holds (
                hold_id, hold_key, account_id, currency, amount_minor,
                captured_minor, released_minor, status, expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, $3, $4, $5, 0, 0, 'active', $6, $7, $7)",
        )
        .bind(plan.hold.hold_id())
        .bind(plan.hold.hold_key())
        .bind(plan.hold.account_id())
        .bind(plan.hold.currency().as_str())
        .bind(plan.hold.amount().as_i64())
        .bind(plan.hold.expires_at())
        .bind(now)
        .execute(tx)
        .await?;

        Ok(plan.hold)
    }

    /// Loads a hold by `hold_id`.
    pub async fn load_hold(
        tx: &mut DbTx<'_>,
        hold_id: &str,
    ) -> Result<Option<LedgerHold>, SqlLedgerError> {
        let row = query(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at_ms,
                    created_at_ms, updated_at_ms
             FROM ledger_holds
             WHERE hold_id = $1",
        )
        .bind(hold_id)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_hold_row).transpose()
    }

    /// Atomically captures `capture_amount` (`<= hold.amount`) from an active hold into
    /// `counter_account_id`, releasing any uncaptured remainder and posting the balanced journal.
    pub async fn capture_hold(
        tx: &mut DbTx<'_>,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> Result<(LedgerHold, PostedJournal), SqlLedgerError> {
        let Some(hold) = load_hold_for_update(tx, hold_id).await? else {
            return Err(SqlLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let mut sorted_ids = vec![hold.account_id().to_owned(), counter_account_id.to_owned()];
        sorted_ids.sort();
        sorted_ids.dedup();
        let accounts = load_accounts_sorted_for_update(tx, &sorted_ids).await?;
        let Some(held_account) = accounts.get(hold.account_id()) else {
            return Err(SqlLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id().to_owned(),
            }));
        };
        let Some(counter_account) = accounts.get(counter_account_id) else {
            return Err(SqlLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: counter_account_id.to_owned(),
            }));
        };

        let plan = plan_capture_hold(
            &hold,
            held_account,
            counter_account,
            capture_amount,
            journal_id,
            journal_key,
            now,
        )?;

        query(
            "UPDATE ledger_accounts
             SET held_minor = $1, version = version + 1, updated_at_ms = $2
             WHERE account_id = $3",
        )
        .bind(plan.next_held_minor)
        .bind(now)
        .bind(held_account.account_id())
        .execute(tx)
        .await?;

        let posted = Self::post_validated_journal(tx, &plan.journal).await?;

        query(
            "UPDATE ledger_holds
             SET status = $1, captured_minor = $2, released_minor = $3, updated_at_ms = $4
             WHERE hold_id = $5",
        )
        .bind(plan.next_hold.status().as_str())
        .bind(plan.next_hold.captured_minor())
        .bind(plan.next_hold.released_minor())
        .bind(now)
        .bind(plan.next_hold.hold_id())
        .execute(tx)
        .await?;

        Ok((plan.next_hold, posted.journal().clone()))
    }

    /// Releases (or marks expired) an active hold, restoring `held_minor` atomically.
    pub async fn release_hold(
        tx: &mut DbTx<'_>,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, SqlLedgerError> {
        let Some(hold) = load_hold_for_update(tx, hold_id).await? else {
            return Err(SqlLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let accounts = load_accounts_sorted_for_update(tx, &[hold.account_id().to_owned()]).await?;
        let Some(held_account) = accounts.get(hold.account_id()) else {
            return Err(SqlLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id().to_owned(),
            }));
        };
        let plan = plan_release_hold(&hold, held_account, as_expired, now)?;

        query(
            "UPDATE ledger_accounts
             SET held_minor = $1, version = version + 1, updated_at_ms = $2
             WHERE account_id = $3",
        )
        .bind(plan.next_held_minor)
        .bind(now)
        .bind(held_account.account_id())
        .execute(tx)
        .await?;

        query(
            "UPDATE ledger_holds
             SET status = $1, captured_minor = 0, released_minor = $2, updated_at_ms = $3
             WHERE hold_id = $4",
        )
        .bind(plan.next_hold.status().as_str())
        .bind(plan.next_hold.released_minor())
        .bind(now)
        .bind(plan.next_hold.hold_id())
        .execute(tx)
        .await?;

        Ok(plan.next_hold)
    }

    async fn post_validated_journal(
        tx: &mut DbTx<'_>,
        validated: &ValidatedJournal,
    ) -> Result<PostJournalOutcome, SqlLedgerError> {
        let draft = validated.draft();
        let existing =
            query("SELECT journal_id, payload_sha256 FROM ledger_journals WHERE journal_key = $1")
                .bind(draft.journal_key.as_str())
                .fetch_optional(tx)
                .await?;

        if let Some(row) = existing {
            let existing_id: String = row.try_get("journal_id")?;
            let existing_sha: String = row.try_get("payload_sha256")?;
            if existing_sha == validated.payload_sha256() {
                let replayed = Self::load_journal(tx, &existing_id).await?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "journal header vanished inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(SqlLedgerError::Ledger(LedgerError::IdempotencyConflict {
                key: draft.journal_key.clone(),
            }));
        }

        let accounts = load_accounts_sorted_for_update(tx, validated.locked_account_ids()).await?;
        let updates = validated.compute_account_updates(&accounts)?;

        let metadata_json = serde_json::to_string(&draft.metadata).map_err(|_| {
            DataIntegrityError::new(
                LEDGER_JOURNALS_TABLE,
                "metadata_json",
                "failed to serialize journal metadata",
            )
        })?;

        query(
            "INSERT INTO ledger_journals (
                journal_id, journal_key, currency, payload_sha256,
                reverses_journal_id, metadata_json, occurred_at_ms
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(draft.journal_id.as_str())
        .bind(draft.journal_key.as_str())
        .bind(draft.currency.as_str())
        .bind(validated.payload_sha256())
        .bind(draft.reverses_journal_id.as_deref())
        .bind(metadata_json)
        .bind(draft.occurred_at)
        .execute(tx)
        .await?;

        for (idx, line) in draft.lines.iter().enumerate() {
            let line_idx = i64::try_from(idx).unwrap_or(i64::MAX);
            query(
                "INSERT INTO ledger_entries (
                    journal_id, line_index, account_id, direction, amount_minor, memo
                 ) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(draft.journal_id.as_str())
            .bind(line_idx)
            .bind(line.account_id.as_str())
            .bind(line.direction.as_str())
            .bind(line.amount.as_i64())
            .bind(line.memo.as_deref())
            .execute(tx)
            .await?;
        }

        for (account_id, new_balance_minor) in updates {
            query(
                "UPDATE ledger_accounts
                 SET balance_minor = $1, version = version + 1, updated_at_ms = $2
                 WHERE account_id = $3",
            )
            .bind(new_balance_minor)
            .bind(draft.occurred_at)
            .bind(account_id.as_str())
            .execute(tx)
            .await?;
        }

        Ok(PostJournalOutcome::Posted(PostedJournal::from_validated(
            validated,
        )))
    }
}
