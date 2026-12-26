//! SQLite row decoding and checked domain hydration for ledger accounts, journals, and holds.

use std::collections::BTreeMap;

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};

use crate::hold::{HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold};
use crate::journal::{
    AccountBalancePolicy, EntryDirection, LEDGER_ACCOUNTS_TABLE, LEDGER_ENTRIES_TABLE,
    LEDGER_JOURNALS_TABLE, LedgerAccount, NormalBalance, PostedJournal, PostingLine,
};

use super::store::{SqliteLedgerError, SqliteLedgerStore};

pub(super) struct AccountRow {
    account_id: String,
    currency: String,
    normal_balance: String,
    balance_policy: String,
    balance_minor: i64,
    held_minor: i64,
    version: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

pub(super) fn extract_account_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRow> {
    Ok(AccountRow {
        account_id: r.get("account_id")?,
        currency: r.get("currency")?,
        normal_balance: r.get("normal_balance")?,
        balance_policy: r.get("balance_policy")?,
        balance_minor: r.get("balance_minor")?,
        held_minor: r.get("held_minor")?,
        version: r.get("version")?,
        created_at_ms: r.get("created_at_ms")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}

pub(super) fn parse_account_row(row: AccountRow) -> Result<LedgerAccount, SqliteLedgerError> {
    let currency = CurrencyCode::parse(&row.currency).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "currency", "invalid currency code")
    })?;
    let normal_balance = NormalBalance::parse(&row.normal_balance).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "normal_balance",
            "unrecognized normal_balance",
        )
    })?;
    let balance_policy = AccountBalancePolicy::parse(&row.balance_policy).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "balance_policy",
            "unrecognized balance_policy",
        )
    })?;
    let version = u64::try_from(row.version).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "version", "negative version")
    })?;
    Ok(LedgerAccount::try_from_persisted(
        row.account_id,
        currency,
        normal_balance,
        balance_policy,
        row.balance_minor,
        row.held_minor,
        version,
        EpochMs::from_millis(row.created_at_ms),
        EpochMs::from_millis(row.updated_at_ms),
    )?)
}

pub(super) fn load_accounts_sorted(
    tx: &Transaction<'_>,
    sorted_ids: &[String],
) -> Result<BTreeMap<String, LedgerAccount>, SqliteLedgerError> {
    let mut map = BTreeMap::new();
    for id in sorted_ids {
        if let Some(acct) = SqliteLedgerStore::load_account(tx, id)? {
            map.insert(acct.account_id().to_owned(), acct);
        }
    }
    Ok(map)
}

pub(super) struct JournalHeaderRow {
    pub(super) journal_id: String,
    pub(super) journal_key: String,
    pub(super) currency: String,
    pub(super) reverses_journal_id: Option<String>,
    pub(super) metadata_json: String,
    pub(super) occurred_at_ms: i64,
}

pub(super) fn extract_journal_header_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<JournalHeaderRow> {
    Ok(JournalHeaderRow {
        journal_id: r.get("journal_id")?,
        journal_key: r.get("journal_key")?,
        currency: r.get("currency")?,
        reverses_journal_id: r.get("reverses_journal_id")?,
        metadata_json: r.get("metadata_json")?,
        occurred_at_ms: r.get("occurred_at_ms")?,
    })
}

pub(super) fn hydrate_journal(
    tx: &Transaction<'_>,
    header: JournalHeaderRow,
) -> Result<PostedJournal, SqliteLedgerError> {
    let currency = CurrencyCode::parse(&header.currency).map_err(|_| {
        DataIntegrityError::new(LEDGER_JOURNALS_TABLE, "currency", "invalid currency code")
    })?;
    let metadata: serde_json::Value =
        serde_json::from_str(&header.metadata_json).map_err(|_| {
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
    let rows = stmt.query_map(params![header.journal_id], |r| {
        Ok((
            r.get::<_, String>("account_id")?,
            r.get::<_, String>("direction")?,
            r.get::<_, i64>("amount_minor")?,
            r.get::<_, Option<String>>("memo")?,
        ))
    })?;

    let mut lines = Vec::new();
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
        lines.push(PostingLine {
            account_id,
            direction,
            amount,
            memo,
        });
    }

    Ok(PostedJournal::try_from_persisted(
        header.journal_id,
        header.journal_key,
        currency,
        lines,
        header.reverses_journal_id,
        metadata,
        EpochMs::from_millis(header.occurred_at_ms),
    )?)
}

pub(super) struct HoldRow {
    hold_id: String,
    hold_key: String,
    account_id: String,
    currency: String,
    amount_minor: i64,
    captured_minor: i64,
    released_minor: i64,
    status: String,
    expires_at_ms: Option<i64>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

pub(super) fn extract_hold_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HoldRow> {
    Ok(HoldRow {
        hold_id: r.get("hold_id")?,
        hold_key: r.get("hold_key")?,
        account_id: r.get("account_id")?,
        currency: r.get("currency")?,
        amount_minor: r.get("amount_minor")?,
        captured_minor: r.get("captured_minor")?,
        released_minor: r.get("released_minor")?,
        status: r.get("status")?,
        expires_at_ms: r.get("expires_at_ms")?,
        created_at_ms: r.get("created_at_ms")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}

pub(super) fn load_hold_by_key(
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

pub(super) fn parse_hold_row(row: HoldRow) -> Result<LedgerHold, SqliteLedgerError> {
    let currency = CurrencyCode::parse(&row.currency).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(row.amount_minor).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "amount_minor", "negative hold amount")
    })?;
    let status = HoldStatus::parse(&row.status).ok_or_else(|| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "status", "unrecognized hold status")
    })?;
    Ok(LedgerHold::try_from_persisted(
        row.hold_id,
        row.hold_key,
        row.account_id,
        currency,
        amount,
        row.captured_minor,
        row.released_minor,
        status,
        row.expires_at_ms.map(EpochMs::from_millis),
        EpochMs::from_millis(row.created_at_ms),
        EpochMs::from_millis(row.updated_at_ms),
    )?)
}
