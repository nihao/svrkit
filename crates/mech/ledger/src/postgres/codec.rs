//! PostgreSQL row decoding and checked domain hydration for ledger accounts and holds.

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_postgres::PgTimestamp;

use crate::hold::{HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold};
use crate::journal::{AccountBalancePolicy, LEDGER_ACCOUNTS_TABLE, LedgerAccount, NormalBalance};

use super::store::PgLedgerError;

pub(super) type PgAccountRow = (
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

pub(super) type PgJournalHeaderRow = (
    String,
    String,
    String,
    Option<String>,
    serde_json::Value,
    PgTimestamp,
);

pub(super) type PgHoldRow = (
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

pub(super) fn parse_pg_account_row(row: PgAccountRow) -> Result<LedgerAccount, PgLedgerError> {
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
    Ok(LedgerAccount::try_from_persisted(
        id,
        currency,
        normal_balance,
        balance_policy,
        balance,
        held,
        version,
        EpochMs::from_micros_trunc(created.into_inner()),
        EpochMs::from_micros_trunc(updated.into_inner()),
    )?)
}

pub(super) fn parse_pg_hold_row(row: PgHoldRow) -> Result<LedgerHold, PgLedgerError> {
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
    Ok(LedgerHold::try_from_persisted(
        hold_id,
        hold_key,
        account_id,
        currency,
        amount,
        captured_minor,
        released_minor,
        status,
        expires_at.map(|t| EpochMs::from_micros_trunc(t.into_inner())),
        EpochMs::from_micros_trunc(created.into_inner()),
        EpochMs::from_micros_trunc(updated.into_inner()),
    )?)
}
