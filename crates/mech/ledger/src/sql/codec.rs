//! Row decoding and checked domain hydration for SQL ledger accounts, journals, and holds.

use std::collections::BTreeMap;

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_db::{DbBackend, DbRow, DbTx, query};

use crate::hold::{HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold};
use crate::journal::{
    AccountBalancePolicy, EntryDirection, LEDGER_ACCOUNTS_TABLE, LEDGER_ENTRIES_TABLE,
    LEDGER_JOURNALS_TABLE, LedgerAccount, NormalBalance, PostedJournal, PostingLine,
};

use super::store::{SqlLedgerError, SqlLedgerStore};

pub(super) fn decode_account_row(row: &DbRow) -> Result<LedgerAccount, SqlLedgerError> {
    let account_id: String = row.try_get("account_id")?;
    let currency_raw: String = row.try_get("currency")?;
    let normal_balance_raw: String = row.try_get("normal_balance")?;
    let balance_policy_raw: String = row.try_get("balance_policy")?;
    let balance_minor: i64 = row.try_get("balance_minor")?;
    let held_minor: i64 = row.try_get("held_minor")?;
    let version_raw: i64 = row.try_get("version")?;
    let created_at: EpochMs = row.try_get("created_at_ms")?;
    let updated_at: EpochMs = row.try_get("updated_at_ms")?;

    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "currency", "invalid currency code")
    })?;
    let normal_balance = NormalBalance::parse(&normal_balance_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "normal_balance",
            "unrecognized normal_balance",
        )
    })?;
    let balance_policy = AccountBalancePolicy::parse(&balance_policy_raw).ok_or_else(|| {
        DataIntegrityError::new(
            LEDGER_ACCOUNTS_TABLE,
            "balance_policy",
            "unrecognized balance_policy",
        )
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_ACCOUNTS_TABLE, "version", "negative version")
    })?;
    Ok(LedgerAccount::try_from_persisted(
        account_id,
        currency,
        normal_balance,
        balance_policy,
        balance_minor,
        held_minor,
        version,
        created_at,
        updated_at,
    )?)
}

pub(super) async fn load_accounts_sorted_for_update(
    tx: &mut DbTx<'_>,
    sorted_ids: &[String],
) -> Result<BTreeMap<String, LedgerAccount>, SqlLedgerError> {
    let mut map = BTreeMap::new();
    let sql = match tx.backend() {
        DbBackend::Postgres => {
            "SELECT account_id, currency, normal_balance, balance_policy,
                    balance_minor, held_minor, version, created_at_ms, updated_at_ms
             FROM ledger_accounts
             WHERE account_id = $1
             FOR UPDATE"
        }
        DbBackend::Sqlite => {
            "SELECT account_id, currency, normal_balance, balance_policy,
                    balance_minor, held_minor, version, created_at_ms, updated_at_ms
             FROM ledger_accounts
             WHERE account_id = $1"
        }
    };
    for id in sorted_ids {
        let row = query(sql).bind(id.as_str()).fetch_optional(tx).await?;
        if let Some(row) = row {
            let acct = decode_account_row(&row)?;
            map.insert(acct.account_id().to_owned(), acct);
        }
    }
    Ok(map)
}

pub(super) async fn hydrate_journal(
    tx: &mut DbTx<'_>,
    header_row: &DbRow,
) -> Result<PostedJournal, SqlLedgerError> {
    let journal_id: String = header_row.try_get("journal_id")?;
    let journal_key: String = header_row.try_get("journal_key")?;
    let currency_raw: String = header_row.try_get("currency")?;
    let reverses_journal_id: Option<String> = header_row.try_get("reverses_journal_id")?;
    let metadata: serde_json::Value =
        header_row.try_get_json(LEDGER_JOURNALS_TABLE, "metadata_json")?;
    let occurred_at: EpochMs = header_row.try_get("occurred_at_ms")?;

    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_JOURNALS_TABLE, "currency", "invalid currency code")
    })?;

    let entry_rows = query(
        "SELECT account_id, direction, amount_minor, memo
         FROM ledger_entries
         WHERE journal_id = $1
         ORDER BY line_index ASC",
    )
    .bind(journal_id.as_str())
    .fetch_all(tx)
    .await?;

    let mut lines = Vec::with_capacity(entry_rows.len());
    for row in entry_rows {
        let account_id: String = row.try_get("account_id")?;
        let dir_raw: String = row.try_get("direction")?;
        let amt_raw: i64 = row.try_get("amount_minor")?;
        let memo: Option<String> = row.try_get("memo")?;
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
        journal_id,
        journal_key,
        currency,
        lines,
        reverses_journal_id,
        metadata,
        occurred_at,
    )?)
}

pub(super) async fn load_hold_by_key(
    tx: &mut DbTx<'_>,
    hold_key: &str,
) -> Result<Option<LedgerHold>, SqlLedgerError> {
    let row = query(
        "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                captured_minor, released_minor, status, expires_at_ms,
                created_at_ms, updated_at_ms
         FROM ledger_holds
         WHERE hold_key = $1",
    )
    .bind(hold_key)
    .fetch_optional(tx)
    .await?;
    row.as_ref().map(decode_hold_row).transpose()
}

pub(super) fn decode_hold_row(row: &DbRow) -> Result<LedgerHold, SqlLedgerError> {
    let hold_id: String = row.try_get("hold_id")?;
    let hold_key: String = row.try_get("hold_key")?;
    let account_id: String = row.try_get("account_id")?;
    let currency_raw: String = row.try_get("currency")?;
    let amount_minor: i64 = row.try_get("amount_minor")?;
    let captured_minor: i64 = row.try_get("captured_minor")?;
    let released_minor: i64 = row.try_get("released_minor")?;
    let status_raw: String = row.try_get("status")?;
    let expires_at: Option<EpochMs> = row.try_get("expires_at_ms")?;
    let created_at: EpochMs = row.try_get("created_at_ms")?;
    let updated_at: EpochMs = row.try_get("updated_at_ms")?;

    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amount_minor).map_err(|_| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "amount_minor", "negative hold amount")
    })?;
    let status = HoldStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(LEDGER_HOLDS_TABLE, "status", "unrecognized hold status")
    })?;
    Ok(LedgerHold::try_from_persisted(
        hold_id,
        hold_key,
        account_id,
        currency,
        amount,
        captured_minor,
        released_minor,
        status,
        expires_at,
        created_at,
        updated_at,
    )?)
}

pub(super) async fn load_hold_for_update(
    tx: &mut DbTx<'_>,
    hold_id: &str,
) -> Result<Option<LedgerHold>, SqlLedgerError> {
    if tx.backend() == DbBackend::Postgres {
        let row = query(
            "SELECT hold_id, hold_key, account_id, currency, amount_minor,
                    captured_minor, released_minor, status, expires_at_ms,
                    created_at_ms, updated_at_ms
             FROM ledger_holds
             WHERE hold_id = $1
             FOR UPDATE",
        )
        .bind(hold_id)
        .fetch_optional(tx)
        .await?;
        return row.as_ref().map(decode_hold_row).transpose();
    }
    SqlLedgerStore::load_hold(tx, hold_id).await
}
