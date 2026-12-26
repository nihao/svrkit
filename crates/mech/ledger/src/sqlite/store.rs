//! In-transaction SQLite double-entry ledger store (`SqliteLedgerStore`).

use svrkit_core::money::NonNegativeMinorAmount;
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};
use svrkit_sqlite::{Migration, SqliteError, classify_sqlite_error_chain};

use crate::hold::{LedgerHold, plan_capture_hold, plan_place_hold, plan_release_hold};
use crate::journal::{
    JournalDraft, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerError, NewLedgerAccount,
    PostJournalOutcome, PostedJournal, ValidatedJournal, build_reversal_draft, validate_journal,
};

use super::codec::{
    extract_account_row, extract_hold_row, extract_journal_header_row, hydrate_journal,
    load_accounts_sorted, load_hold_by_key, parse_account_row, parse_hold_row,
};
use super::ddl::LEDGER_SCHEMA_DDL;

#[derive(Debug, thiserror::Error)]
pub enum SqliteLedgerError {
    #[error("{0}")]
    Ledger(#[from] LedgerError),
    #[error("corrupt ledger persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQLite ledger error: {0}")]
    Sqlite(#[from] SqliteError),
}

impl From<SqliteLedgerError> for svrkit_core::ApplicationError {
    fn from(err: SqliteLedgerError) -> Self {
        match err {
            SqliteLedgerError::Ledger(err) => Self::from(err),
            SqliteLedgerError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqliteLedgerError::Sqlite(err) => Self::from(err),
        }
    }
}

impl From<rusqlite::Error> for SqliteLedgerError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::from(value))
    }
}

impl ClassifyRetry for SqliteLedgerError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Ledger(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Sqlite(err) => classify_sqlite_error_chain(err),
        }
    }
}

/// In-transaction SQLite double-entry ledger store.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteLedgerStore;

impl SqliteLedgerStore {
    /// Creates a [`SqliteLedgerStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating the SQLite ledger tables and indices.
    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        LEDGER_SCHEMA_DDL
    }

    /// Constructs an explicit [`Migration`] creating the ledger tables at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_ledger_tables", self.schema_ddl())
    }

    /// Creates a new ledger account with zero balance and zero holds.
    pub fn create_account(
        tx: &Transaction<'_>,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, SqliteLedgerError> {
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO ledger_accounts (
                account_id, currency, normal_balance, balance_policy,
                balance_minor, held_minor, version, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 0, 0, 1, ?5, ?5)",
            params![
                spec.account_id,
                spec.currency.as_str(),
                spec.normal_balance.as_str(),
                spec.balance_policy.as_str(),
                now.as_millis(),
            ],
        )?;
        if inserted == 0 {
            return Err(SqliteLedgerError::Ledger(
                LedgerError::AccountAlreadyExists {
                    account_id: spec.account_id.clone(),
                },
            ));
        }
        Ok(LedgerAccount::new_zero(spec, now))
    }

    /// Loads a ledger account by ID, failing closed on corrupt persisted fields.
    pub fn load_account(
        tx: &Transaction<'_>,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, SqliteLedgerError> {
        let row = tx
            .query_row(
                "SELECT account_id, currency, normal_balance, balance_policy,
                        balance_minor, held_minor, version, created_at_ms, updated_at_ms
                 FROM ledger_accounts
                 WHERE account_id = ?1",
                params![account_id],
                extract_account_row,
            )
            .optional()?;
        row.map(parse_account_row).transpose()
    }

    /// Loads an immutable posted journal by `journal_id`.
    pub fn load_journal(
        tx: &Transaction<'_>,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, SqliteLedgerError> {
        let row = tx
            .query_row(
                "SELECT journal_id, journal_key, currency, reverses_journal_id, metadata_json, occurred_at_ms
                 FROM ledger_journals
                 WHERE journal_id = ?1",
                params![journal_id],
                extract_journal_header_row,
            )
            .optional()?;
        let Some(header) = row else {
            return Ok(None);
        };
        Ok(Some(hydrate_journal(tx, header)?))
    }

    /// Idempotently posts a double-entry journal, locking/loading accounts in deterministic
    /// ascending `account_id` order.
    pub fn post_journal(
        tx: &Transaction<'_>,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, SqliteLedgerError> {
        let validated = validate_journal(draft)?;
        Self::post_validated_journal(tx, &validated)
    }

    /// Reverses a previously posted journal immutably by posting opposite-direction entries.
    pub fn reverse_journal(
        tx: &Transaction<'_>,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, SqliteLedgerError> {
        let Some(original) = Self::load_journal(tx, original_journal_id)? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::JournalNotFound {
                journal_id: original_journal_id.to_owned(),
            }));
        };
        let existing_rev: Option<(String, String)> = tx
            .query_row(
                "SELECT journal_id, journal_key FROM ledger_journals WHERE reverses_journal_id = ?1",
                params![original_journal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((rev_id, existing_key)) = existing_rev {
            if existing_key == reversal_key {
                let replayed = Self::load_journal(tx, &rev_id)?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "reversal row disappeared inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(SqliteLedgerError::Ledger(
                LedgerError::JournalAlreadyReversed {
                    journal_id: original_journal_id.to_owned(),
                },
            ));
        }

        let rev_draft = build_reversal_draft(&original, reversal_id, reversal_key, now)?;
        Self::post_journal(tx, &rev_draft)
    }

    /// Idempotently places a balance hold on `account_id` keyed by `hold_key`.
    pub fn place_hold(
        tx: &Transaction<'_>,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> Result<LedgerHold, SqliteLedgerError> {
        if let Some(existing) = load_hold_by_key(tx, hold_key)? {
            if existing.account_id() == account_id && existing.amount() == amount {
                return Ok(existing);
            }
            return Err(SqliteLedgerError::Ledger(
                LedgerError::IdempotencyConflict {
                    key: hold_key.to_owned(),
                },
            ));
        }

        let Some(account) = Self::load_account(tx, account_id)? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: account_id.to_owned(),
            }));
        };
        let plan = plan_place_hold(&account, hold_id, hold_key, amount, expires_at, now)?;

        tx.execute(
            "UPDATE ledger_accounts
             SET held_minor = ?1, version = version + 1, updated_at_ms = ?2
             WHERE account_id = ?3",
            params![plan.next_held_minor, now.as_millis(), account.account_id()],
        )?;
        tx.execute(
            "INSERT INTO ledger_holds (
                hold_id, hold_key, account_id, currency, amount_minor,
                captured_minor, released_minor, status, expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 'active', ?6, ?7, ?7)",
            params![
                plan.hold.hold_id(),
                plan.hold.hold_key(),
                plan.hold.account_id(),
                plan.hold.currency().as_str(),
                plan.hold.amount().as_i64(),
                plan.hold.expires_at().map(EpochMs::as_millis),
                now.as_millis(),
            ],
        )?;
        Ok(plan.hold)
    }

    /// Loads a hold by `hold_id`.
    pub fn load_hold(
        tx: &Transaction<'_>,
        hold_id: &str,
    ) -> Result<Option<LedgerHold>, SqliteLedgerError> {
        let row = tx
            .query_row(
                "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                        captured_minor, released_minor, status, expires_at_ms,
                        created_at_ms, updated_at_ms
                 FROM ledger_holds
                 WHERE hold_id = ?1",
                params![hold_id],
                extract_hold_row,
            )
            .optional()?;
        row.map(parse_hold_row).transpose()
    }

    /// Atomically captures `capture_amount` (`<= hold.amount`) from an active hold into
    /// `counter_account_id`, releasing any uncaptured remainder and posting the balanced journal.
    pub fn capture_hold(
        tx: &Transaction<'_>,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> Result<(LedgerHold, PostedJournal), SqliteLedgerError> {
        let Some(hold) = Self::load_hold(tx, hold_id)? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let mut sorted_ids = vec![hold.account_id().to_owned(), counter_account_id.to_owned()];
        sorted_ids.sort();
        sorted_ids.dedup();
        let accounts = load_accounts_sorted(tx, &sorted_ids)?;
        let Some(held_account) = accounts.get(hold.account_id()) else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id().to_owned(),
            }));
        };
        let Some(counter_account) = accounts.get(counter_account_id) else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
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

        // Release held_minor first so the balance update sees the freed reservation.
        tx.execute(
            "UPDATE ledger_accounts
             SET held_minor = ?1, version = version + 1, updated_at_ms = ?2
             WHERE account_id = ?3",
            params![
                plan.next_held_minor,
                now.as_millis(),
                held_account.account_id()
            ],
        )?;
        let posted = Self::post_validated_journal(tx, &plan.journal)?;
        tx.execute(
            "UPDATE ledger_holds
             SET status = ?1, captured_minor = ?2, released_minor = ?3, updated_at_ms = ?4
             WHERE hold_id = ?5",
            params![
                plan.next_hold.status().as_str(),
                plan.next_hold.captured_minor(),
                plan.next_hold.released_minor(),
                now.as_millis(),
                plan.next_hold.hold_id(),
            ],
        )?;
        Ok((plan.next_hold, posted.journal().clone()))
    }

    /// Releases (or marks expired) an active hold, restoring `held_minor` atomically.
    pub fn release_hold(
        tx: &Transaction<'_>,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, SqliteLedgerError> {
        let Some(hold) = Self::load_hold(tx, hold_id)? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let Some(held_account) = Self::load_account(tx, hold.account_id())? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id().to_owned(),
            }));
        };
        let plan = plan_release_hold(&hold, &held_account, as_expired, now)?;

        tx.execute(
            "UPDATE ledger_accounts
             SET held_minor = ?1, version = version + 1, updated_at_ms = ?2
             WHERE account_id = ?3",
            params![
                plan.next_held_minor,
                now.as_millis(),
                held_account.account_id()
            ],
        )?;
        tx.execute(
            "UPDATE ledger_holds
             SET status = ?1, captured_minor = 0, released_minor = ?2, updated_at_ms = ?3
             WHERE hold_id = ?4",
            params![
                plan.next_hold.status().as_str(),
                plan.next_hold.released_minor(),
                now.as_millis(),
                plan.next_hold.hold_id(),
            ],
        )?;
        Ok(plan.next_hold)
    }

    fn post_validated_journal(
        tx: &Transaction<'_>,
        validated: &ValidatedJournal,
    ) -> Result<PostJournalOutcome, SqliteLedgerError> {
        let draft = validated.draft();
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT journal_id, payload_sha256 FROM ledger_journals WHERE journal_key = ?1",
                params![draft.journal_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((existing_id, existing_sha)) = existing {
            if existing_sha == validated.payload_sha256() {
                let replayed = Self::load_journal(tx, &existing_id)?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "journal header vanished inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(SqliteLedgerError::Ledger(
                LedgerError::IdempotencyConflict {
                    key: draft.journal_key.clone(),
                },
            ));
        }

        let accounts = load_accounts_sorted(tx, validated.locked_account_ids())?;
        let updates = validated.compute_account_updates(&accounts)?;

        let metadata_json = serde_json::to_string(&draft.metadata).map_err(|_| {
            DataIntegrityError::new(
                LEDGER_JOURNALS_TABLE,
                "metadata_json",
                "failed to serialize journal metadata",
            )
        })?;

        tx.execute(
            "INSERT INTO ledger_journals (
                journal_id, journal_key, currency, payload_sha256,
                reverses_journal_id, metadata_json, occurred_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                draft.journal_id,
                draft.journal_key,
                draft.currency.as_str(),
                validated.payload_sha256(),
                draft.reverses_journal_id,
                metadata_json,
                draft.occurred_at.as_millis(),
            ],
        )?;

        for (idx, line) in draft.lines.iter().enumerate() {
            let line_idx = i64::try_from(idx).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO ledger_entries (
                    journal_id, line_index, account_id, direction, amount_minor, memo
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    draft.journal_id,
                    line_idx,
                    line.account_id,
                    line.direction.as_str(),
                    line.amount.as_i64(),
                    line.memo,
                ],
            )?;
        }

        for (account_id, new_balance_minor) in updates {
            tx.execute(
                "UPDATE ledger_accounts
                 SET balance_minor = ?1, version = version + 1, updated_at_ms = ?2
                 WHERE account_id = ?3",
                params![new_balance_minor, draft.occurred_at.as_millis(), account_id],
            )?;
        }

        Ok(PostJournalOutcome::Posted(PostedJournal::from_validated(
            validated,
        )))
    }
}
