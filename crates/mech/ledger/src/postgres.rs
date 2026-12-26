//! Schema-qualified PostgreSQL persistence adapter for double-entry ledgers and
//! balance holds.
//!
//! All mutating methods take `&mut sqlx::Transaction<'_, Postgres>` and lock accounts strictly in
//! ascending `account_id` order (`ORDER BY account_id ASC FOR UPDATE`) to prevent deadlocks across
//! concurrent multi-account postings.

use std::collections::BTreeMap;

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_postgres::sqlx::{self, PgPool, Postgres, Transaction};
use svrkit_postgres::{
    IdentifierError, PgTimestamp, QualifiedTable, classify_sqlx_error, validate_pg_identifier,
};

use crate::port::{LedgerStore, LedgerStoreError};

use crate::pure::{
    AccountBalancePolicy, EntryDirection, HoldStatus, JournalDraft, LEDGER_ACCOUNTS_TABLE,
    LEDGER_ENTRIES_TABLE, LEDGER_HOLDS_TABLE, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerError,
    LedgerHold, NewLedgerAccount, NormalBalance, PostJournalOutcome, PostedJournal, PostingLine,
    ValidatedJournal, build_reversal_draft, plan_capture_hold, plan_place_hold, plan_release_hold,
    validate_journal,
};

/// Protocol-agnostic errors returned by PostgreSQL ledger persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum PgLedgerError {
    #[error("{0}")]
    Ledger(#[from] LedgerError),
    #[error("corrupt ledger persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL ledger error: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<PgLedgerError> for svrkit_core::ApplicationError {
    fn from(err: PgLedgerError) -> Self {
        use svrkit_core::{ErrorKind, RetryClass};
        match err {
            PgLedgerError::Ledger(err) => Self::from(err),
            PgLedgerError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgLedgerError::Database(raw) => match svrkit_postgres::classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgLedgerError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgLedgerError::Database(raw))
                }
            },
        }
    }
}

impl ClassifyRetry for PgLedgerError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Ledger(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Database(err) => classify_sqlx_error(err),
        }
    }
}

/// Schema-qualified PostgreSQL double-entry ledger store operating within caller transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgLedgerStore {
    schema: String,
    accounts_table: QualifiedTable,
    journals_table: QualifiedTable,
    entries_table: QualifiedTable,
    holds_table: QualifiedTable,
}

impl PgLedgerStore {
    /// Constructs a ledger store scoped to `schema`.
    pub fn new(schema: &str) -> Result<Self, IdentifierError> {
        validate_pg_identifier(schema)?;
        Ok(Self {
            schema: schema.to_owned(),
            accounts_table: QualifiedTable::new(schema, LEDGER_ACCOUNTS_TABLE)?,
            journals_table: QualifiedTable::new(schema, LEDGER_JOURNALS_TABLE)?,
            entries_table: QualifiedTable::new(schema, LEDGER_ENTRIES_TABLE)?,
            holds_table: QualifiedTable::new(schema, LEDGER_HOLDS_TABLE)?,
        })
    }

    fn q_accounts(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.accounts_table.schema(),
            self.accounts_table.table()
        )
    }

    fn q_journals(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.journals_table.schema(),
            self.journals_table.table()
        )
    }

    fn q_entries(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.entries_table.schema(),
            self.entries_table.table()
        )
    }

    fn q_holds(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.holds_table.schema(),
            self.holds_table.table()
        )
    }

    /// Generates explicit schema-qualified DDL safe under hardened `search_path = pg_catalog`.
    #[must_use]
    pub fn schema_ddl(&self) -> String {
        let acct = self.q_accounts();
        let jrnl = self.q_journals();
        let ent = self.q_entries();
        let hold = self.q_holds();
        let schema = &self.schema;
        format!(
            "\
CREATE TABLE IF NOT EXISTS {acct} (
    account_id TEXT PRIMARY KEY,
    currency TEXT NOT NULL,
    normal_balance TEXT NOT NULL CHECK (normal_balance IN ('debit', 'credit')),
    balance_policy TEXT NOT NULL CHECK (balance_policy IN ('unrestricted', 'non_negative_available')),
    balance_minor BIGINT NOT NULL DEFAULT 0,
    held_minor BIGINT NOT NULL DEFAULT 0 CHECK (held_minor >= 0),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK (balance_policy <> 'non_negative_available' OR balance_minor - held_minor >= 0)
);
CREATE TABLE IF NOT EXISTS {jrnl} (
    journal_id TEXT PRIMARY KEY,
    journal_key TEXT NOT NULL UNIQUE,
    currency TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    reverses_journal_id TEXT UNIQUE REFERENCES {jrnl}(journal_id),
    metadata_json JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS {ent} (
    journal_id TEXT NOT NULL REFERENCES {jrnl}(journal_id),
    line_index INTEGER NOT NULL CHECK (line_index >= 0),
    account_id TEXT NOT NULL REFERENCES {acct}(account_id),
    direction TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    memo TEXT,
    PRIMARY KEY (journal_id, line_index)
);
CREATE INDEX IF NOT EXISTS \"idx_{schema}_ledger_entries_account\"
    ON {ent} (account_id, journal_id);
CREATE TABLE IF NOT EXISTS {hold} (
    hold_id TEXT PRIMARY KEY,
    hold_key TEXT NOT NULL UNIQUE,
    account_id TEXT NOT NULL REFERENCES {acct}(account_id),
    currency TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    captured_minor BIGINT NOT NULL DEFAULT 0 CHECK (captured_minor >= 0),
    released_minor BIGINT NOT NULL DEFAULT 0 CHECK (released_minor >= 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired')),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK (captured_minor + released_minor <= amount_minor)
);"
        )
    }

    /// Creates a new ledger account inside `tx`.
    pub async fn create_account(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, PgLedgerError> {
        let q = self.q_accounts();
        let sql = format!(
            "INSERT INTO {q} (
                account_id, currency, normal_balance, balance_policy,
                balance_minor, held_minor, version, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, 0, 0, 1, $5, $5)
             ON CONFLICT (account_id) DO NOTHING"
        );
        let ts = PgTimestamp::new(now.to_micros());
        let res = sqlx::query(&sql)
            .bind(&spec.account_id)
            .bind(spec.currency.as_str())
            .bind(spec.normal_balance.as_str())
            .bind(spec.balance_policy.as_str())
            .bind(ts)
            .execute(&mut **tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(PgLedgerError::Ledger(LedgerError::AccountAlreadyExists {
                account_id: spec.account_id.clone(),
            }));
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

    /// Loads a ledger account by ID inside `tx`.
    pub async fn load_account(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, PgLedgerError> {
        let q = self.q_accounts();
        let sql = format!(
            "SELECT account_id, currency, normal_balance, balance_policy,
                    balance_minor, held_minor, version, created_at, updated_at
             FROM {q} WHERE account_id = $1"
        );
        let row: Option<PgAccountRow> = sqlx::query_as(&sql)
            .bind(account_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_account_row).transpose()
    }

    /// Loads an immutable posted journal by `journal_id`.
    pub async fn load_journal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, PgLedgerError> {
        let q = self.q_journals();
        let sql = format!(
            "SELECT journal_id, journal_key, currency, reverses_journal_id, metadata_json, occurred_at
             FROM {q} WHERE journal_id = $1"
        );
        let row: Option<PgJournalHeaderRow> = sqlx::query_as(&sql)
            .bind(journal_id)
            .fetch_optional(&mut **tx)
            .await?;
        match row {
            Some(header) => Ok(Some(self.hydrate_journal(tx, header).await?)),
            None => Ok(None),
        }
    }

    /// Idempotently posts a double-entry journal inside `tx`, acquiring row locks on involved
    /// accounts in strict ascending `account_id` order (`ORDER BY account_id ASC FOR UPDATE`).
    pub async fn post_journal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let validated = validate_journal(draft)?;
        self.post_validated_journal(tx, &validated).await
    }

    /// Reverses a previously posted journal immutably inside `tx`.
    pub async fn reverse_journal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let Some(original) = self.load_journal(tx, original_journal_id).await? else {
            return Err(PgLedgerError::Ledger(LedgerError::JournalNotFound {
                journal_id: original_journal_id.to_owned(),
            }));
        };
        let q = self.q_journals();
        let sql = format!(
            "SELECT journal_id, journal_key FROM {q} WHERE reverses_journal_id = $1 FOR UPDATE"
        );
        let existing_rev: Option<(String, String)> = sqlx::query_as(&sql)
            .bind(original_journal_id)
            .fetch_optional(&mut **tx)
            .await?;
        if let Some((rev_id, existing_key)) = existing_rev {
            if existing_key == reversal_key {
                let replayed = self.load_journal(tx, &rev_id).await?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "reversal row disappeared inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(PgLedgerError::Ledger(LedgerError::JournalAlreadyReversed {
                journal_id: original_journal_id.to_owned(),
            }));
        }

        let rev_draft = build_reversal_draft(&original, reversal_id, reversal_key, now)?;
        self.post_journal(tx, &rev_draft).await
    }

    /// Idempotently places a balance hold on `account_id` inside `tx` with `FOR UPDATE` row lock.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors explicit idempotency/audit keys required by caller transaction"
    )]
    pub async fn place_hold(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> Result<LedgerHold, PgLedgerError> {
        if let Some(existing) = self.load_hold_by_key(tx, hold_key).await? {
            if existing.account_id == account_id && existing.amount == amount {
                return Ok(existing);
            }
            return Err(PgLedgerError::Ledger(LedgerError::IdempotencyConflict {
                key: hold_key.to_owned(),
            }));
        }

        let locked = self
            .lock_accounts_ascending(tx, &[account_id.to_owned()])
            .await?;
        let Some(account) = locked.get(account_id) else {
            return Err(PgLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: account_id.to_owned(),
            }));
        };
        let plan = plan_place_hold(account, hold_id, hold_key, amount, expires_at, now)?;

        let qa = self.q_accounts();
        let upd_sql = format!(
            "UPDATE {qa} SET held_minor = $1, version = version + 1, updated_at = $2
             WHERE account_id = $3"
        );
        sqlx::query(&upd_sql)
            .bind(plan.next_held_minor)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(&account.account_id)
            .execute(&mut **tx)
            .await?;

        let qh = self.q_holds();
        let ins_sql = format!(
            "INSERT INTO {qh} (
                hold_id, hold_key, account_id, currency, amount_minor,
                captured_minor, released_minor, status, expires_at, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, 0, 0, 'active', $6, $7, $7)"
        );
        let ts = PgTimestamp::new(now.to_micros());
        sqlx::query(&ins_sql)
            .bind(&plan.hold.hold_id)
            .bind(&plan.hold.hold_key)
            .bind(&plan.hold.account_id)
            .bind(plan.hold.currency.as_str())
            .bind(plan.hold.amount.as_i64())
            .bind(
                plan.hold
                    .expires_at
                    .map(|e| PgTimestamp::new(e.to_micros())),
            )
            .bind(ts)
            .execute(&mut **tx)
            .await?;
        Ok(plan.hold)
    }

    /// Loads a [`LedgerHold`] by `hold_id`.
    pub async fn load_hold(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hold_id: &str,
    ) -> Result<Option<LedgerHold>, PgLedgerError> {
        let qh = self.q_holds();
        let sql = format!(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at, created_at, updated_at
             FROM {qh} WHERE hold_id = $1"
        );
        let row: Option<PgHoldRow> = sqlx::query_as(&sql)
            .bind(hold_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_hold_row).transpose()
    }

    /// Atomically captures `capture_amount` (`<= hold.amount`) from an active hold inside `tx`,
    /// locking the hold and involved accounts in ascending `account_id` order.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors explicit idempotency/audit keys required by caller transaction"
    )]
    pub async fn capture_hold(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> Result<(LedgerHold, PostedJournal), PgLedgerError> {
        let Some(hold) = self.load_hold_for_update(tx, hold_id).await? else {
            return Err(PgLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let mut ids = vec![hold.account_id.clone(), counter_account_id.to_owned()];
        ids.sort();
        ids.dedup();
        let accounts = self.lock_accounts_ascending(tx, &ids).await?;
        let Some(held_account) = accounts.get(&hold.account_id) else {
            return Err(PgLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id,
            }));
        };
        let Some(counter_account) = accounts.get(counter_account_id) else {
            return Err(PgLedgerError::Ledger(LedgerError::AccountNotFound {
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

        let qa = self.q_accounts();
        let upd_acct = format!(
            "UPDATE {qa} SET held_minor = $1, version = version + 1, updated_at = $2
             WHERE account_id = $3"
        );
        sqlx::query(&upd_acct)
            .bind(plan.next_held_minor)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(&held_account.account_id)
            .execute(&mut **tx)
            .await?;

        let posted = self.post_validated_journal(tx, &plan.journal).await?;

        let qh = self.q_holds();
        let upd_hold = format!(
            "UPDATE {qh}
             SET status = $1, captured_minor = $2, released_minor = $3, updated_at = $4
             WHERE hold_id = $5"
        );
        sqlx::query(&upd_hold)
            .bind(plan.next_hold.status.as_str())
            .bind(plan.next_hold.captured_minor)
            .bind(plan.next_hold.released_minor)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(&plan.next_hold.hold_id)
            .execute(&mut **tx)
            .await?;

        Ok((plan.next_hold, posted.journal().clone()))
    }

    /// Releases (or marks expired) an active hold inside `tx`.
    pub async fn release_hold(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, PgLedgerError> {
        let Some(hold) = self.load_hold_for_update(tx, hold_id).await? else {
            return Err(PgLedgerError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            }));
        };
        let accounts = self
            .lock_accounts_ascending(tx, core::slice::from_ref(&hold.account_id))
            .await?;
        let Some(held_account) = accounts.get(&hold.account_id) else {
            return Err(PgLedgerError::Ledger(LedgerError::AccountNotFound {
                account_id: hold.account_id,
            }));
        };
        let plan = plan_release_hold(&hold, held_account, as_expired, now)?;

        let qa = self.q_accounts();
        let upd_acct = format!(
            "UPDATE {qa} SET held_minor = $1, version = version + 1, updated_at = $2
             WHERE account_id = $3"
        );
        sqlx::query(&upd_acct)
            .bind(plan.next_held_minor)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(&held_account.account_id)
            .execute(&mut **tx)
            .await?;

        let qh = self.q_holds();
        let upd_hold = format!(
            "UPDATE {qh}
             SET status = $1, captured_minor = 0, released_minor = $2, updated_at = $3
             WHERE hold_id = $4"
        );
        sqlx::query(&upd_hold)
            .bind(plan.next_hold.status.as_str())
            .bind(plan.next_hold.released_minor)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(&plan.next_hold.hold_id)
            .execute(&mut **tx)
            .await?;

        Ok(plan.next_hold)
    }

    async fn lock_accounts_ascending(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        sorted_ids: &[String],
    ) -> Result<BTreeMap<String, LedgerAccount>, PgLedgerError> {
        let qa = self.q_accounts();
        let sql = format!(
            "SELECT account_id, currency, normal_balance, balance_policy,
                    balance_minor, held_minor, version, created_at, updated_at
             FROM {qa}
             WHERE account_id = ANY($1)
             ORDER BY account_id ASC
             FOR UPDATE"
        );
        let rows: Vec<PgAccountRow> = sqlx::query_as(&sql)
            .bind(sorted_ids)
            .fetch_all(&mut **tx)
            .await?;
        let mut map = BTreeMap::new();
        for row in rows {
            let acct = parse_pg_account_row(row)?;
            map.insert(acct.account_id.clone(), acct);
        }
        Ok(map)
    }

    async fn post_validated_journal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        validated: &ValidatedJournal,
    ) -> Result<PostJournalOutcome, PgLedgerError> {
        let draft = validated.draft();
        let qj = self.q_journals();
        let check_sql =
            format!("SELECT journal_id, payload_sha256 FROM {qj} WHERE journal_key = $1");
        let existing: Option<(String, String)> = sqlx::query_as(&check_sql)
            .bind(&draft.journal_key)
            .fetch_optional(&mut **tx)
            .await?;
        if let Some((existing_id, existing_sha)) = existing {
            if existing_sha == validated.payload_sha256() {
                let replayed = self.load_journal(tx, &existing_id).await?.ok_or_else(|| {
                    DataIntegrityError::new(
                        LEDGER_JOURNALS_TABLE,
                        "journal_id",
                        "journal header vanished inside transaction",
                    )
                })?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(PgLedgerError::Ledger(LedgerError::IdempotencyConflict {
                key: draft.journal_key.clone(),
            }));
        }

        let accounts = self
            .lock_accounts_ascending(tx, validated.locked_account_ids())
            .await?;
        let updates = validated.compute_account_updates(&accounts)?;

        let ins_j = format!(
            "INSERT INTO {qj} (
                journal_id, journal_key, currency, payload_sha256,
                reverses_journal_id, metadata_json, occurred_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)"
        );
        sqlx::query(&ins_j)
            .bind(&draft.journal_id)
            .bind(&draft.journal_key)
            .bind(draft.currency.as_str())
            .bind(validated.payload_sha256())
            .bind(&draft.reverses_journal_id)
            .bind(sqlx::types::Json(&draft.metadata))
            .bind(PgTimestamp::new(draft.occurred_at.to_micros()))
            .execute(&mut **tx)
            .await?;

        let qe = self.q_entries();
        let ins_e = format!(
            "INSERT INTO {qe} (
                journal_id, line_index, account_id, direction, amount_minor, memo
             ) VALUES ($1, $2, $3, $4, $5, $6)"
        );
        for (idx, line) in draft.lines.iter().enumerate() {
            let line_idx = i32::try_from(idx).unwrap_or(i32::MAX);
            sqlx::query(&ins_e)
                .bind(&draft.journal_id)
                .bind(line_idx)
                .bind(&line.account_id)
                .bind(line.direction.as_str())
                .bind(line.amount.as_i64())
                .bind(&line.memo)
                .execute(&mut **tx)
                .await?;
        }

        let qa = self.q_accounts();
        let upd_a = format!(
            "UPDATE {qa} SET balance_minor = $1, version = version + 1, updated_at = $2
             WHERE account_id = $3"
        );
        let ts = PgTimestamp::new(draft.occurred_at.to_micros());
        for (account_id, new_balance) in updates {
            sqlx::query(&upd_a)
                .bind(new_balance)
                .bind(ts)
                .bind(&account_id)
                .execute(&mut **tx)
                .await?;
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

    async fn hydrate_journal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        header: PgJournalHeaderRow,
    ) -> Result<PostedJournal, PgLedgerError> {
        let (journal_id, journal_key, curr_raw, reverses_journal_id, metadata, occurred_at) =
            header;
        let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
            DataIntegrityError::new(LEDGER_JOURNALS_TABLE, "currency", "invalid currency code")
        })?;
        let qe = self.q_entries();
        let sql = format!(
            "SELECT account_id, direction, amount_minor, memo
             FROM {qe} WHERE journal_id = $1 ORDER BY line_index ASC"
        );
        let rows: Vec<(String, String, i64, Option<String>)> = sqlx::query_as(&sql)
            .bind(&journal_id)
            .fetch_all(&mut **tx)
            .await?;

        let mut lines = Vec::with_capacity(rows.len());
        let mut debit_sum: i128 = 0;
        let mut credit_sum: i128 = 0;
        for (account_id, dir_raw, amt_raw, memo) in rows {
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
            return Err(PgLedgerError::Corrupt(DataIntegrityError::new(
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
            occurred_at: EpochMs::from_micros_trunc(occurred_at.into_inner()),
        })
    }

    async fn load_hold_for_update(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hold_id: &str,
    ) -> Result<Option<LedgerHold>, PgLedgerError> {
        let qh = self.q_holds();
        let sql = format!(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at, created_at, updated_at
             FROM {qh} WHERE hold_id = $1 FOR UPDATE"
        );
        let row: Option<PgHoldRow> = sqlx::query_as(&sql)
            .bind(hold_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_hold_row).transpose()
    }

    async fn load_hold_by_key(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hold_key: &str,
    ) -> Result<Option<LedgerHold>, PgLedgerError> {
        let qh = self.q_holds();
        let sql = format!(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at, created_at, updated_at
             FROM {qh} WHERE hold_key = $1"
        );
        let row: Option<PgHoldRow> = sqlx::query_as(&sql)
            .bind(hold_key)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_hold_row).transpose()
    }
}

type PgAccountRow = (
    String,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    PgTimestamp,
    PgTimestamp,
);
type PgJournalHeaderRow = (
    String,
    String,
    String,
    Option<String>,
    serde_json::Value,
    PgTimestamp,
);
type PgHoldRow = (
    String,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    String,
    Option<PgTimestamp>,
    PgTimestamp,
    PgTimestamp,
);

fn parse_pg_account_row(row: PgAccountRow) -> Result<LedgerAccount, PgLedgerError> {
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
        created_at: EpochMs::from_micros_trunc(created.into_inner()),
        updated_at: EpochMs::from_micros_trunc(updated.into_inner()),
    };
    let _ = acct.available_minor()?;
    Ok(acct)
}

fn parse_pg_hold_row(row: PgHoldRow) -> Result<LedgerHold, PgLedgerError> {
    let (
        hold_id,
        hold_key,
        account_id,
        curr_raw,
        amt_raw,
        captured_minor,
        released_minor,
        status_raw,
        expires_at,
        created,
        updated,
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
        expires_at: expires_at.map(|t| EpochMs::from_micros_trunc(t.into_inner())),
        created_at: EpochMs::from_micros_trunc(created.into_inner()),
        updated_at: EpochMs::from_micros_trunc(updated.into_inner()),
    };
    hold.verify_integrity()?;
    Ok(hold)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_ledger_schema_ddl_is_schema_qualified_with_integrity_checks() {
        let store = PgLedgerStore::new("finance").expect("store");
        let ddl = store.schema_ddl();
        assert!(ddl.contains("\"finance\".\"ledger_accounts\""));
        assert!(ddl.contains("\"finance\".\"ledger_journals\""));
        assert!(ddl.contains("\"finance\".\"ledger_entries\""));
        assert!(ddl.contains("\"finance\".\"ledger_holds\""));
        assert!(ddl.contains("idx_finance_ledger_entries_account"));
        assert!(ddl.contains("CHECK (captured_minor + released_minor <= amount_minor)"));
    }
}
