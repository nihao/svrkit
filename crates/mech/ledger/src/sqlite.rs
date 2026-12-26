//! In-transaction SQLite persistence adapter for double-entry ledgers and holds.
//!
//! All mutating operations take a caller-owned `&rusqlite::Transaction<'_>` (recommended via
//! `SqlitePool::write_tx` using `BEGIN IMMEDIATE`) so business state, ledger entries, and outbox
//! jobs commit atomically in a single transaction.

use std::collections::BTreeMap;

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};
use svrkit_sqlite::{Migration, SqliteError, SqlitePool, classify_sqlite_error_chain};

use crate::port::{LedgerStore, LedgerStoreError};

use crate::pure::{
    AccountBalancePolicy, EntryDirection, HoldStatus, JournalDraft, LEDGER_ACCOUNTS_TABLE,
    LEDGER_ENTRIES_TABLE, LEDGER_HOLDS_TABLE, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerError,
    LedgerHold, NewLedgerAccount, NormalBalance, PostJournalOutcome, PostedJournal, PostingLine,
    ValidatedJournal, build_reversal_draft, plan_capture_hold, plan_place_hold, plan_release_hold,
    validate_journal,
};

/// Explicit SQLite DDL for double-entry ledger tables and integrity constraints.
const LEDGER_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS ledger_accounts (
    account_id TEXT PRIMARY KEY,
    currency TEXT NOT NULL,
    normal_balance TEXT NOT NULL CHECK (normal_balance IN ('debit', 'credit')),
    balance_policy TEXT NOT NULL CHECK (balance_policy IN ('unrestricted', 'non_negative_available')),
    balance_minor INTEGER NOT NULL DEFAULT 0,
    held_minor INTEGER NOT NULL DEFAULT 0 CHECK (held_minor >= 0),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    CHECK (balance_policy <> 'non_negative_available' OR balance_minor - held_minor >= 0)
);
CREATE TABLE IF NOT EXISTS ledger_journals (
    journal_id TEXT PRIMARY KEY,
    journal_key TEXT NOT NULL UNIQUE,
    currency TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    reverses_journal_id TEXT UNIQUE,
    metadata_json TEXT NOT NULL,
    occurred_at_ms INTEGER NOT NULL,
    FOREIGN KEY (reverses_journal_id) REFERENCES ledger_journals(journal_id)
);
CREATE TABLE IF NOT EXISTS ledger_entries (
    journal_id TEXT NOT NULL,
    line_index INTEGER NOT NULL CHECK (line_index >= 0),
    account_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    memo TEXT,
    PRIMARY KEY (journal_id, line_index),
    FOREIGN KEY (journal_id) REFERENCES ledger_journals(journal_id),
    FOREIGN KEY (account_id) REFERENCES ledger_accounts(account_id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_entries_account
    ON ledger_entries (account_id, journal_id);
CREATE TABLE IF NOT EXISTS ledger_holds (
    hold_id TEXT PRIMARY KEY,
    hold_key TEXT NOT NULL UNIQUE,
    account_id TEXT NOT NULL,
    currency TEXT NOT NULL,
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    captured_minor INTEGER NOT NULL DEFAULT 0 CHECK (captured_minor >= 0),
    released_minor INTEGER NOT NULL DEFAULT 0 CHECK (released_minor >= 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired')),
    expires_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    CHECK (captured_minor + released_minor <= amount_minor),
    FOREIGN KEY (account_id) REFERENCES ledger_accounts(account_id)
);";

/// Constructs an explicit [`Migration`] creating the ledger tables at `version`.
#[must_use]
pub const fn ledger_schema_migration(version: i64) -> Migration {
    SqliteLedgerStore::new().migration(version)
}

/// Protocol-agnostic errors returned by SQLite ledger persistence operations.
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
        Ok(LedgerAccount {
            account_id: spec.account_id.clone(),
            currency: spec.currency,
            normal_balance: spec.normal_balance,
            balance_policy: spec.balance_policy,
            balance_minor: 0,
            held_minor: 0,
            version: 1,
            created_at: now,
            updated_at: now,
        })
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
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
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
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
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
            if existing.account_id == account_id && existing.amount == amount {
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
            params![plan.next_held_minor, now.as_millis(), account.account_id],
        )?;
        tx.execute(
            "INSERT INTO ledger_holds (
                hold_id, hold_key, account_id, currency, amount_minor,
                captured_minor, released_minor, status, expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 'active', ?6, ?7, ?7)",
            params![
                plan.hold.hold_id,
                plan.hold.hold_key,
                plan.hold.account_id,
                plan.hold.currency.as_str(),
                plan.hold.amount.as_i64(),
                plan.hold.expires_at.map(EpochMs::as_millis),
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
        let mut sorted_ids = vec![hold.account_id.clone(), counter_account_id.to_owned()];
        sorted_ids.sort();
        sorted_ids.dedup();
        let accounts = load_accounts_sorted(tx, &sorted_ids)?;
        let Some(held_account) = accounts.get(&hold.account_id) else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id,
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
                held_account.account_id
            ],
        )?;
        let posted = Self::post_validated_journal(tx, &plan.journal)?;
        tx.execute(
            "UPDATE ledger_holds
             SET status = ?1, captured_minor = ?2, released_minor = ?3, updated_at_ms = ?4
             WHERE hold_id = ?5",
            params![
                plan.next_hold.status.as_str(),
                plan.next_hold.captured_minor,
                plan.next_hold.released_minor,
                now.as_millis(),
                plan.next_hold.hold_id,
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
        let Some(held_account) = Self::load_account(tx, &hold.account_id)? else {
            return Err(SqliteLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id,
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
                held_account.account_id
            ],
        )?;
        tx.execute(
            "UPDATE ledger_holds
             SET status = ?1, captured_minor = 0, released_minor = ?2, updated_at_ms = ?3
             WHERE hold_id = ?4",
            params![
                plan.next_hold.status.as_str(),
                plan.next_hold.released_minor,
                now.as_millis(),
                plan.next_hold.hold_id,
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

        Ok(PostJournalOutcome::Posted(PostedJournal {
            journal_id: draft.journal_id.clone(),
            journal_key: draft.journal_key.clone(),
            currency: draft.currency,
            lines: draft.lines.clone(),
            reverses_journal_id: draft.reverses_journal_id.clone(),
            metadata: draft.metadata.clone(),
            occurred_at: draft.occurred_at,
        }))
    }
}

fn load_accounts_sorted(
    tx: &Transaction<'_>,
    sorted_ids: &[String],
) -> Result<BTreeMap<String, LedgerAccount>, SqliteLedgerError> {
    let mut map = BTreeMap::new();
    for id in sorted_ids {
        if let Some(acct) = SqliteLedgerStore::load_account(tx, id)? {
            map.insert(acct.account_id.clone(), acct);
        }
    }
    Ok(map)
}

type RawAccountRow = (String, String, String, String, i64, i64, i64, i64, i64);

fn parse_account_row(row: RawAccountRow) -> Result<LedgerAccount, SqliteLedgerError> {
    let (id, curr_raw, norm_raw, pol_raw, balance, held, ver_raw, created, updated) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "currency", "invalid currency code")
    })?;
    let normal_balance = NormalBalance::parse(&norm_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "normal_balance",
            "unrecognized normal_balance",
        )
    })?;
    let balance_policy = AccountBalancePolicy::parse(&pol_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "balance_policy",
            "unrecognized balance_policy",
        )
    })?;
    let version = u64::try_from(ver_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "version", "negative version")
    })?;
    let acct = LedgerAccount {
        account_id: id,
        currency,
        normal_balance,
        balance_policy,
        balance_minor: balance,
        held_minor: held,
        version,
        created_at: EpochMs::from_millis(created),
        updated_at: EpochMs::from_millis(updated),
    };
    let _ = acct.available_minor()?;
    Ok(acct)
}

type RawJournalHeader = (String, String, String, Option<String>, String, i64);

fn hydrate_journal(
    tx: &Transaction<'_>,
    header: RawJournalHeader,
) -> Result<PostedJournal, SqliteLedgerError> {
    let (journal_id, journal_key, curr_raw, reverses_journal_id, metadata_json, occurred_ms) =
        header;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_JOURNALS_TABLE, "currency", "invalid currency code")
    })?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata_json).map_err(|_| {
        DataIntegrityError::new(
            LEDGER_JOURNALS_TABLE,
            "metadata_json",
            "corrupt metadata_json",
        )
    })?;

    let mut stmt = tx.prepare_cached(
        "SELECT account_id, direction, amount_minor, memo
         FROM ledger_entries
         WHERE journal_id = ?1
         ORDER BY line_index ASC",
    )?;
    let rows = stmt.query_map(params![journal_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;

    let mut lines = Vec::new();
    let mut debit_sum: i128 = 0;
    let mut credit_sum: i128 = 0;
    for row in rows {
        let (account_id, dir_raw, amt_raw, memo) = row?;
        let direction = EntryDirection::parse(&dir_raw).ok_or_else(|| {
            DataIntegrityError::new(LEDGER_ENTRIES_TABLE, "direction", "invalid direction")
        })?;
        let amount = NonNegativeMinorAmount::new(amt_raw)
            .ok()
            .filter(|a| !a.is_zero())
            .ok_or_else(|| {
                DataIntegrityError::new(
                    LEDGER_ENTRIES_TABLE,
                    "amount_minor",
                    "non-positive amount_minor",
                )
            })?;
        match direction {
            EntryDirection::Debit => debit_sum += i128::from(amt_raw),
            EntryDirection::Credit => credit_sum += i128::from(amt_raw),
        }
        lines.push(PostingLine {
            account_id,
            direction,
            amount,
            memo,
        });
    }
    if lines.len() < 2 || debit_sum != credit_sum {
        return Err(SqliteLedgerError::Corrupt(DataIntegrityError::new(
            LEDGER_ENTRIES_TABLE,
            "amount_minor",
            "persisted journal violates double-entry conservation",
        )));
    }

    Ok(PostedJournal {
        journal_id,
        journal_key,
        currency,
        lines,
        reverses_journal_id,
        metadata,
        occurred_at: EpochMs::from_millis(occurred_ms),
    })
}

type RawHoldRow = (
    String,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    String,
    Option<i64>,
    i64,
    i64,
);

fn extract_hold_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawHoldRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
    ))
}

fn load_hold_by_key(
    tx: &Transaction<'_>,
    hold_key: &str,
) -> Result<Option<LedgerHold>, SqliteLedgerError> {
    let row = tx
        .query_row(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at_ms,
                    created_at_ms, updated_at_ms
             FROM ledger_holds
             WHERE hold_key = ?1",
            params![hold_key],
            extract_hold_row,
        )
        .optional()?;
    row.map(parse_hold_row).transpose()
}

fn parse_hold_row(row: RawHoldRow) -> Result<LedgerHold, SqliteLedgerError> {
    let (
        hold_id,
        hold_key,
        account_id,
        curr_raw,
        amt_raw,
        captured_minor,
        released_minor,
        status_raw,
        expires_at_ms,
        created_ms,
        updated_ms,
    ) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amt_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "amount_minor", "negative hold amount")
    })?;
    let status = HoldStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "status", "unrecognized hold status")
    })?;
    let hold = LedgerHold {
        hold_id,
        hold_key,
        account_id,
        currency,
        amount,
        captured_minor,
        released_minor,
        status,
        expires_at: expires_at_ms.map(EpochMs::from_millis),
        created_at: EpochMs::from_millis(created_ms),
        updated_at: EpochMs::from_millis(updated_ms),
    };
    hold.verify_integrity()?;
    Ok(hold)
}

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

#[cfg(test)]
mod tests {
    use svrkit_sqlite::SqlitePool;

    use super::*;

    #[test]
    fn sqlite_ledger_roundtrips_post_idempotency_reversal_and_hold_lifecycle() {
        let pool = SqlitePool::open_in_memory().expect("open");
        pool.migrate(&[ledger_schema_migration(1)])
            .expect("migrate");

        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let clearing = NewLedgerAccount::new(
            "clearing:cny",
            CurrencyCode::CNY,
            NormalBalance::Debit,
            AccountBalancePolicy::Unrestricted,
        )
        .expect("clearing");
        let wallet = NewLedgerAccount::new(
            "wallet:u1",
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::NonNegativeAvailable,
        )
        .expect("wallet");
        let revenue = NewLedgerAccount::new(
            "rev:platform",
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
        )
        .expect("rev");

        pool.write_tx::<_, SqliteLedgerError, _>(|tx| {
            SqliteLedgerStore::create_account(tx, &clearing, t0)?;
            SqliteLedgerStore::create_account(tx, &wallet, t0)?;
            SqliteLedgerStore::create_account(tx, &revenue, t0)?;

            // Top up wallet:u1 by 1000 minor units (debit clearing, credit wallet).
            let topup = JournalDraft::new(
                "j-topup-1",
                "jk-topup-1",
                CurrencyCode::CNY,
                vec![
                    PostingLine::debit(
                        "clearing:cny",
                        NonNegativeMinorAmount::new(1000).expect("1000"),
                    )?,
                    PostingLine::credit(
                        "wallet:u1",
                        NonNegativeMinorAmount::new(1000).expect("1000"),
                    )?,
                ],
                t0,
            );
            let first = SqliteLedgerStore::post_journal(tx, &topup)?;
            assert!(!first.is_replayed());
            let replay = SqliteLedgerStore::post_journal(tx, &topup)?;
            assert!(replay.is_replayed());

            // Conflicting payload on same journal_key fails closed.
            let conflict = JournalDraft::new(
                "j-topup-2",
                "jk-topup-1",
                CurrencyCode::CNY,
                vec![
                    PostingLine::debit(
                        "clearing:cny",
                        NonNegativeMinorAmount::new(900).expect("900"),
                    )?,
                    PostingLine::credit(
                        "wallet:u1",
                        NonNegativeMinorAmount::new(900).expect("900"),
                    )?,
                ],
                t0,
            );
            assert!(matches!(
                SqliteLedgerStore::post_journal(tx, &conflict),
                Err(SqliteLedgerError::Ledger(
                    LedgerError::IdempotencyConflict { .. }
                ))
            ));

            // Hold 600, partially capture 400 -> wallet balance 600, held 0, revenue 400.
            let hold = SqliteLedgerStore::place_hold(
                tx,
                "wallet:u1",
                "h-1",
                "hk-1",
                NonNegativeMinorAmount::new(600).expect("600"),
                None,
                t0,
            )?;
            assert_eq!(hold.status, HoldStatus::Active);

            let (captured, cap_journal) = SqliteLedgerStore::capture_hold(
                tx,
                "h-1",
                NonNegativeMinorAmount::new(400).expect("400"),
                "rev:platform",
                "j-cap-1",
                "jk-cap-1",
                EpochMs::from_millis(t0.as_millis() + 1_000),
            )?;
            assert_eq!(captured.status, HoldStatus::Captured);
            assert_eq!(captured.captured_minor, 400);
            assert_eq!(captured.released_minor, 200);
            assert_eq!(cap_journal.journal_id, "j-cap-1");

            // Reverse capture journal -> wallet restored to 1000, revenue back to 0.
            let rev_out = SqliteLedgerStore::reverse_journal(
                tx,
                "j-cap-1",
                "j-rev-1",
                "jk-rev-1",
                EpochMs::from_millis(t0.as_millis() + 2_000),
            )?;
            assert!(!rev_out.is_replayed());
            Ok(())
        })
        .expect("tx");

        let w = pool
            .read_tx::<_, SqliteLedgerError, _>(|tx| {
                SqliteLedgerStore::load_account(tx, "wallet:u1")
            })
            .expect("read")
            .expect("exists");
        assert_eq!(w.balance_minor, 1000);
        assert_eq!(w.held_minor, 0);
        let r = pool
            .read_tx::<_, SqliteLedgerError, _>(|tx| {
                SqliteLedgerStore::load_account(tx, "rev:platform")
            })
            .expect("read")
            .expect("exists");
        assert_eq!(r.balance_minor, 0);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn sqlite_ledger_pool_store_passes_shared_contract() {
        let pool = SqlitePool::open_in_memory().expect("pool");
        pool.migrate(&[ledger_schema_migration(1)])
            .expect("migrate");
        let store = SqliteLedgerPoolStore::new(pool);
        crate::testing::contract::run_ledger_contract(&store)
            .await
            .expect("sqlite ledger store must pass shared contract");
    }
}
