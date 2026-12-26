//! In-transaction SQLite persistence adapter for payment/refund intents and
//! atomic `provider_event_id` deduplication.
//!
//! Callers execute mutating methods inside `SqlitePool::write_tx` (`BEGIN IMMEDIATE`) so
//! three-phase lock-free RPC persistence, business domain updates, ledger entries, and outbox
//! jobs commit atomically without holding SQLite write locks during outbound network I/O.

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};
use svrkit_sqlite::{Migration, SqliteError, SqlitePool, classify_sqlite_error_chain};

use crate::port::{PaymentStore, PaymentStoreError};

use crate::pure::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PaymentConvergence, PaymentError, PaymentIntent,
    PaymentStatus, ProviderChargeSnapshot, ProviderEventReceipt, ProviderRefundSnapshot,
    ProviderRefundStatus, REFUND_INTENTS_TABLE, RefundConvergence, RefundIntent, RefundStatus,
    converge_payment, converge_refund, plan_create_payment, plan_create_refund,
    record_charge_outcome, record_refund_outcome,
};

/// Explicit SQLite DDL for payment intents, refund intents, and deduplicated provider events.
const PAYMENT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS payment_intents (
    intent_id TEXT PRIMARY KEY,
    merchant_trade_no TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    provider_trade_no TEXT UNIQUE,
    currency TEXT NOT NULL,
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    captured_minor INTEGER NOT NULL DEFAULT 0 CHECK (captured_minor >= 0 AND captured_minor <= amount_minor),
    refunded_minor INTEGER NOT NULL DEFAULT 0 CHECK (refunded_minor >= 0),
    pending_refund_minor INTEGER NOT NULL DEFAULT 0 CHECK (pending_refund_minor >= 0),
    status TEXT NOT NULL CHECK (status IN (
        'pending_submission', 'awaiting_action', 'outcome_unknown', 'succeeded', 'failed', 'closed'
    )),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    CHECK (refunded_minor + pending_refund_minor <= captured_minor)
);
CREATE TABLE IF NOT EXISTS refund_intents (
    refund_id TEXT PRIMARY KEY,
    payment_intent_id TEXT NOT NULL,
    merchant_trade_no TEXT NOT NULL,
    merchant_refund_no TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    provider_refund_no TEXT UNIQUE,
    currency TEXT NOT NULL,
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    status TEXT NOT NULL CHECK (status IN (
        'pending_submission', 'processing', 'outcome_unknown', 'succeeded', 'failed', 'closed'
    )),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (payment_intent_id) REFERENCES payment_intents(intent_id)
);
CREATE INDEX IF NOT EXISTS idx_refund_intents_payment
    ON refund_intents (payment_intent_id, created_at_ms);
CREATE TABLE IF NOT EXISTS payment_provider_events (
    provider TEXT NOT NULL,
    provider_event_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, provider_event_id)
);";

/// Constructs an explicit [`Migration`] creating the payment tables at `version`.
#[must_use]
pub const fn payment_schema_migration(version: i64) -> Migration {
    SqlitePaymentStore::new().migration(version)
}

/// Protocol-agnostic errors returned by SQLite payment persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum SqlitePaymentError {
    #[error("{0}")]
    Payment(#[from] PaymentError),
    #[error("corrupt payment persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQLite payment error: {0}")]
    Sqlite(#[from] SqliteError),
}

impl From<SqlitePaymentError> for svrkit_core::ApplicationError {
    fn from(err: SqlitePaymentError) -> Self {
        match err {
            SqlitePaymentError::Payment(err) => Self::from(err),
            SqlitePaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqlitePaymentError::Sqlite(err) => Self::from(err),
        }
    }
}

impl From<rusqlite::Error> for SqlitePaymentError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::from(value))
    }
}

impl ClassifyRetry for SqlitePaymentError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Payment(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Sqlite(err) => classify_sqlite_error_chain(err),
        }
    }
}

/// In-transaction SQLite payment & refund intent store.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqlitePaymentStore;

impl SqlitePaymentStore {
    /// Creates a [`SqlitePaymentStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating the SQLite payment tables and indices.
    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        PAYMENT_SCHEMA_DDL
    }

    /// Constructs an explicit [`Migration`] creating the payment tables at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_payment_tables", self.schema_ddl())
    }

    /// **Tx1**: Idempotently creates a [`PaymentIntent`] in `PendingSubmission` with an immutable
    /// `merchant_trade_no`. Release the transaction before invoking outbound `create_charge`.
    pub fn create_payment_intent(
        tx: &Transaction<'_>,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, SqlitePaymentError> {
        let planned = plan_create_payment(
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )?;
        if let Some(existing) = Self::load_payment_by_trade_no(tx, merchant_trade_no)? {
            if existing.provider == provider
                && existing.currency == currency
                && existing.amount == amount
            {
                return Ok(existing);
            }
            return Err(SqlitePaymentError::Payment(
                PaymentError::DuplicateMerchantTradeNo {
                    merchant_trade_no: merchant_trade_no.to_owned(),
                },
            ));
        }
        tx.execute(
            "INSERT INTO payment_intents (
                intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                status, version, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, NULL, ?4, ?5, 0, 0, 0, 'pending_submission', 1, ?6, ?6)",
            params![
                planned.intent_id,
                planned.merchant_trade_no,
                planned.provider,
                planned.currency.as_str(),
                planned.amount.as_i64(),
                now.as_millis(),
            ],
        )?;
        Ok(planned)
    }

    /// Loads a [`PaymentIntent`] by `intent_id`.
    pub fn load_payment(
        tx: &Transaction<'_>,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, SqlitePaymentError> {
        let row = tx
            .query_row(
                "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                        amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                        status, version, created_at_ms, updated_at_ms
                 FROM payment_intents WHERE intent_id = ?1",
                params![intent_id],
                extract_payment_row,
            )
            .optional()?;
        row.map(parse_payment_row).transpose()
    }

    /// Loads a [`PaymentIntent`] by immutable `merchant_trade_no`.
    pub fn load_payment_by_trade_no(
        tx: &Transaction<'_>,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, SqlitePaymentError> {
        let row = tx
            .query_row(
                "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                        amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                        status, version, created_at_ms, updated_at_ms
                 FROM payment_intents WHERE merchant_trade_no = ?1",
                params![merchant_trade_no],
                extract_payment_row,
            )
            .optional()?;
        row.map(parse_payment_row).transpose()
    }

    /// **Tx2**: Records the outcome of the lock-free `create_charge` RPC (`AwaitingAction` or
    /// `OutcomeUnknown`).
    pub fn record_charge_submission(
        tx: &Transaction<'_>,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, SqlitePaymentError> {
        let Some(current) = Self::load_payment_by_trade_no(tx, merchant_trade_no)? else {
            return Err(SqlitePaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: merchant_trade_no.to_owned(),
            }));
        };
        let conv = record_charge_outcome(&current, provider_trade_no, unknown_outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            persist_payment_update(tx, current.version, &conv.next)?;
        }
        Ok(conv)
    }

    /// Atomically records an inbound `(provider, provider_event_id)` deduplication receipt inside
    /// the caller's transaction.
    pub fn record_provider_event_once(
        tx: &Transaction<'_>,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, SqlitePaymentError> {
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO payment_provider_events (
                provider, provider_event_id, payload_sha256, received_at_ms
             ) VALUES (?1, ?2, ?3, ?4)",
            params![provider, provider_event_id, payload_sha256, now.as_millis()],
        )?;
        if inserted == 0 {
            Ok(ProviderEventReceipt::Duplicate)
        } else {
            Ok(ProviderEventReceipt::FirstSeen)
        }
    }

    /// Monotonically converges a [`PaymentIntent`] against a [`ProviderChargeSnapshot`],
    /// returning the updated intent and optional domain event for caller-owned outbox enqueue.
    pub fn converge_payment(
        tx: &Transaction<'_>,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, SqlitePaymentError> {
        let Some(current) = Self::load_payment_by_trade_no(tx, &snapshot.merchant_trade_no)? else {
            return Err(SqlitePaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: snapshot.merchant_trade_no.clone(),
            }));
        };
        let conv = converge_payment(&current, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            persist_payment_update(tx, current.version, &conv.next)?;
        }
        Ok(conv)
    }

    /// **Refund Tx1**: Atomically reserves refund headroom (`pending_refund_minor += amount`)
    /// guarded by conditional SQL update + `CHECK (refunded_minor + pending_refund_minor <= captured_minor)`.
    pub fn reserve_refund_intent(
        tx: &Transaction<'_>,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), SqlitePaymentError> {
        if let Some(existing) = Self::load_refund_by_no(tx, merchant_refund_no)? {
            if existing.payment_intent_id == payment_intent_id && existing.amount == amount {
                let payment = Self::load_payment(tx, payment_intent_id)?.ok_or_else(|| {
                    DataIntegrityError::new(
                        PAYMENT_INTENTS_TABLE,
                        "intent_id",
                        "parent payment missing for existing refund",
                    )
                })?;
                return Ok((payment, existing));
            }
            return Err(SqlitePaymentError::Payment(
                PaymentError::DuplicateMerchantRefundNo {
                    merchant_refund_no: merchant_refund_no.to_owned(),
                },
            ));
        }

        let Some(payment) = Self::load_payment(tx, payment_intent_id)? else {
            return Err(SqlitePaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: payment_intent_id.to_owned(),
            }));
        };
        let (next_payment, refund) =
            plan_create_refund(&payment, refund_id, merchant_refund_no, amount, now)?;

        let updated = tx.execute(
            "UPDATE payment_intents
             SET pending_refund_minor = pending_refund_minor + ?1,
                 version = ?2,
                 updated_at_ms = ?3
             WHERE intent_id = ?4
               AND status = 'succeeded'
               AND version = ?5
               AND refunded_minor + pending_refund_minor + ?1 <= captured_minor",
            params![
                amount.as_i64(),
                i64::try_from(next_payment.version).unwrap_or(i64::MAX),
                now.as_millis(),
                payment.intent_id,
                i64::try_from(payment.version).unwrap_or(i64::MAX),
            ],
        )?;
        if updated == 0 {
            let available = payment.refundable_minor()?;
            return Err(SqlitePaymentError::Payment(
                PaymentError::RefundExceedsCaptured {
                    requested_minor: amount.as_i64(),
                    available_minor: available,
                },
            ));
        }

        tx.execute(
            "INSERT INTO refund_intents (
                refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                provider, provider_refund_no, currency, amount_minor,
                status, version, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, 'pending_submission', 1, ?8, ?8)",
            params![
                refund.refund_id,
                refund.payment_intent_id,
                refund.merchant_trade_no,
                refund.merchant_refund_no,
                refund.provider,
                refund.currency.as_str(),
                refund.amount.as_i64(),
                now.as_millis(),
            ],
        )?;
        Ok((next_payment, refund))
    }

    /// Loads a [`RefundIntent`] by immutable `merchant_refund_no`.
    pub fn load_refund_by_no(
        tx: &Transaction<'_>,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, SqlitePaymentError> {
        let row = tx
            .query_row(
                "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                        provider, provider_refund_no, currency, amount_minor,
                        status, version, created_at_ms, updated_at_ms
                 FROM refund_intents WHERE merchant_refund_no = ?1",
                params![merchant_refund_no],
                extract_refund_row,
            )
            .optional()?;
        row.map(parse_refund_row).transpose()
    }

    /// **Refund Tx2**: Records the outcome of the lock-free `create_refund` RPC.
    pub fn record_refund_submission(
        tx: &Transaction<'_>,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, SqlitePaymentError> {
        let Some(refund) = Self::load_refund_by_no(tx, merchant_refund_no)? else {
            return Err(SqlitePaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: merchant_refund_no.to_owned(),
            }));
        };
        let payment = Self::load_payment(tx, &refund.payment_intent_id)?.ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "parent payment missing for refund",
            )
        })?;
        let conv = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version != payment.version {
                persist_payment_update(tx, payment.version, &conv.next_payment)?;
            }
            persist_refund_update(tx, refund.version, &conv.next_refund)?;
        }
        Ok(conv)
    }

    /// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`]
    /// atomically inside `tx`.
    pub fn converge_refund(
        tx: &Transaction<'_>,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, SqlitePaymentError> {
        let Some(refund) = Self::load_refund_by_no(tx, &snapshot.merchant_refund_no)? else {
            return Err(SqlitePaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: snapshot.merchant_refund_no.clone(),
            }));
        };
        let payment = Self::load_payment(tx, &refund.payment_intent_id)?.ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "parent payment missing for refund",
            )
        })?;
        let conv = converge_refund(&payment, &refund, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version != payment.version {
                persist_payment_update(tx, payment.version, &conv.next_payment)?;
            }
            persist_refund_update(tx, refund.version, &conv.next_refund)?;
        }
        Ok(conv)
    }
}

fn persist_payment_update(
    tx: &Transaction<'_>,
    expected_version: u64,
    next: &PaymentIntent,
) -> Result<(), SqlitePaymentError> {
    let updated = tx.execute(
        "UPDATE payment_intents
         SET provider_trade_no = ?1,
             captured_minor = ?2,
             refunded_minor = ?3,
             pending_refund_minor = ?4,
             status = ?5,
             version = ?6,
             updated_at_ms = ?7
         WHERE intent_id = ?8 AND version = ?9",
        params![
            next.provider_trade_no,
            next.captured_minor,
            next.refunded_minor,
            next.pending_refund_minor,
            next.status.as_str(),
            i64::try_from(next.version).unwrap_or(i64::MAX),
            next.updated_at.as_millis(),
            next.intent_id,
            i64::try_from(expected_version).unwrap_or(i64::MAX),
        ],
    )?;
    if updated == 0 {
        return Err(SqlitePaymentError::Corrupt(DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "version",
            "payment intent version diverged inside write transaction",
        )));
    }
    Ok(())
}

fn persist_refund_update(
    tx: &Transaction<'_>,
    expected_version: u64,
    next: &RefundIntent,
) -> Result<(), SqlitePaymentError> {
    let updated = tx.execute(
        "UPDATE refund_intents
         SET provider_refund_no = ?1,
             status = ?2,
             version = ?3,
             updated_at_ms = ?4
         WHERE refund_id = ?5 AND version = ?6",
        params![
            next.provider_refund_no,
            next.status.as_str(),
            i64::try_from(next.version).unwrap_or(i64::MAX),
            next.updated_at.as_millis(),
            next.refund_id,
            i64::try_from(expected_version).unwrap_or(i64::MAX),
        ],
    )?;
    if updated == 0 {
        return Err(SqlitePaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "version",
            "refund intent version diverged inside write transaction",
        )));
    }
    Ok(())
}

type RawPaymentRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    i64,
    i64,
    i64,
    String,
    i64,
    i64,
    i64,
);

fn extract_payment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawPaymentRow> {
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
        r.get(11)?,
        r.get(12)?,
    ))
}

fn parse_payment_row(row: RawPaymentRow) -> Result<PaymentIntent, SqlitePaymentError> {
    let (
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no,
        curr_raw,
        amt_raw,
        captured_minor,
        refunded_minor,
        pending_refund_minor,
        status_raw,
        ver_raw,
        created_ms,
        updated_ms,
    ) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amt_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "amount_minor", "negative amount")
    })?;
    let status = PaymentStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "status", "invalid payment status")
    })?;
    let version = u64::try_from(ver_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "version", "negative version")
    })?;
    let intent = PaymentIntent {
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no,
        currency,
        amount,
        captured_minor,
        refunded_minor,
        pending_refund_minor,
        status,
        version,
        created_at: EpochMs::from_millis(created_ms),
        updated_at: EpochMs::from_millis(updated_ms),
    };
    intent.verify_integrity()?;
    Ok(intent)
}

type RawRefundRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    String,
    i64,
    i64,
    i64,
);

fn extract_refund_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRefundRow> {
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
        r.get(11)?,
    ))
}

fn parse_refund_row(row: RawRefundRow) -> Result<RefundIntent, SqlitePaymentError> {
    let (
        refund_id,
        payment_intent_id,
        merchant_trade_no,
        merchant_refund_no,
        provider,
        provider_refund_no,
        curr_raw,
        amt_raw,
        status_raw,
        ver_raw,
        created_ms,
        updated_ms,
    ) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amt_raw).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "amount_minor",
            "negative refund amount",
        )
    })?;
    let status = RefundStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "status", "invalid refund status")
    })?;
    let version = u64::try_from(ver_raw).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "version", "negative version")
    })?;
    let refund = RefundIntent {
        refund_id,
        payment_intent_id,
        merchant_trade_no,
        merchant_refund_no,
        provider,
        provider_refund_no,
        currency,
        amount,
        status,
        version,
        created_at: EpochMs::from_millis(created_ms),
        updated_at: EpochMs::from_millis(updated_ms),
    };
    refund.verify_integrity()?;
    Ok(refund)
}

impl From<SqlitePaymentError> for PaymentStoreError {
    fn from(err: SqlitePaymentError) -> Self {
        match err {
            SqlitePaymentError::Payment(err) => Self::Payment(err),
            SqlitePaymentError::Corrupt(fact) => Self::Corrupt(fact),
            SqlitePaymentError::Sqlite(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite payment adapter implementing [`PaymentStore`] with atomic per-operation
/// transactions.
#[derive(Debug, Clone)]
pub struct SqlitePaymentPoolStore {
    pool: SqlitePool,
}

impl SqlitePaymentPoolStore {
    /// Wraps `pool` for atomic [`PaymentStore`] operations.
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl PaymentStore for SqlitePaymentPoolStore {
    async fn create_payment_intent(
        &self,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, PaymentStoreError> {
        let iid = intent_id.to_owned();
        let mtn = merchant_trade_no.to_owned();
        let prov = provider.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqlitePaymentStore::create_payment_intent(
                    tx, &iid, &mtn, &prov, currency, amount, now,
                )
            })
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn load_payment(
        &self,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let iid = intent_id.to_owned();
        self.pool
            .read_tx_async(move |tx| SqlitePaymentStore::load_payment(tx, &iid))
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn load_payment_by_trade_no(
        &self,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let mtn = merchant_trade_no.to_owned();
        self.pool
            .read_tx_async(move |tx| SqlitePaymentStore::load_payment_by_trade_no(tx, &mtn))
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn record_charge_submission(
        &self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mtn = merchant_trade_no.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqlitePaymentStore::record_charge_submission(
                    tx,
                    &mtn,
                    provider_trade_no,
                    unknown_outcome,
                    now,
                )
            })
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn record_provider_event_once(
        &self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, PaymentStoreError> {
        let prov = provider.to_owned();
        let eid = provider_event_id.to_owned();
        let sha = payload_sha256.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqlitePaymentStore::record_provider_event_once(tx, &prov, &eid, &sha, now)
            })
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn converge_payment(
        &self,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let snap = snapshot.clone();
        self.pool
            .write_tx_async(move |tx| SqlitePaymentStore::converge_payment(tx, &snap, now))
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn reserve_refund_intent(
        &self,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), PaymentStoreError> {
        let pid = payment_intent_id.to_owned();
        let rid = refund_id.to_owned();
        let mrn = merchant_refund_no.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqlitePaymentStore::reserve_refund_intent(tx, &pid, &rid, &mrn, amount, now)
            })
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn load_refund_by_no(
        &self,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PaymentStoreError> {
        let mrn = merchant_refund_no.to_owned();
        self.pool
            .read_tx_async(move |tx| SqlitePaymentStore::load_refund_by_no(tx, &mrn))
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn record_refund_submission(
        &self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mrn = merchant_refund_no.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqlitePaymentStore::record_refund_submission(
                    tx,
                    &mrn,
                    provider_refund_no,
                    outcome,
                    now,
                )
            })
            .await
            .map_err(PaymentStoreError::from)
    }

    async fn converge_refund(
        &self,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let snap = snapshot.clone();
        self.pool
            .write_tx_async(move |tx| SqlitePaymentStore::converge_refund(tx, &snap, now))
            .await
            .map_err(PaymentStoreError::from)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use svrkit_sqlite::SqlitePool;

    use super::*;
    use crate::pure::ProviderChargeStatus;

    #[test]
    fn sqlite_wal_prevents_concurrent_over_refund_and_deduplicates_provider_events() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("payments.db");
        let pool = SqlitePool::open_file(&db_path).expect("open wal");
        pool.migrate(&[payment_schema_migration(1)])
            .expect("migrate");

        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let amt = NonNegativeMinorAmount::new(1_000).expect("1000");

        pool.write_tx::<_, SqlitePaymentError, _>(|tx| {
            SqlitePaymentStore::create_payment_intent(
                tx,
                "pi-wal-1",
                "mtn-wal-1",
                "gw",
                CurrencyCode::CNY,
                amt,
                t0,
            )?;
            // Duplicate event deduplication in the same transaction.
            let first =
                SqlitePaymentStore::record_provider_event_once(tx, "gw", "evt-1", "sha-1", t0)?;
            assert_eq!(first, ProviderEventReceipt::FirstSeen);
            let dup =
                SqlitePaymentStore::record_provider_event_once(tx, "gw", "evt-1", "sha-1", t0)?;
            assert_eq!(dup, ProviderEventReceipt::Duplicate);

            let conv = SqlitePaymentStore::converge_payment(
                tx,
                &ProviderChargeSnapshot {
                    merchant_trade_no: "mtn-wal-1".to_owned(),
                    provider_trade_no: Some("pgw-1".to_owned()),
                    currency: CurrencyCode::CNY,
                    amount: amt,
                    status: ProviderChargeStatus::Succeeded,
                    occurred_at: t0,
                },
                t0,
            )?;
            assert_eq!(conv.next.status, PaymentStatus::Succeeded);
            Ok(())
        })
        .expect("seed succeeded payment");

        // 8 concurrent threads each try to refund 600 of a 1000 payment -> strictly 1 succeeds!
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for idx in 0..8 {
            let pool = pool.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                pool.write_tx::<_, SqlitePaymentError, _>(|tx| {
                    SqlitePaymentStore::reserve_refund_intent(
                        tx,
                        "pi-wal-1",
                        &format!("rf-{idx}"),
                        &format!("mrn-{idx}"),
                        NonNegativeMinorAmount::new(600).expect("600"),
                        EpochMs::from_millis(1_700_000_005_000),
                    )
                })
            }));
        }

        let mut ok_count = 0usize;
        let mut over_refund_count = 0usize;
        for h in handles {
            match h.join().expect("thread") {
                Ok(_) => ok_count += 1,
                Err(SqlitePaymentError::Payment(PaymentError::RefundExceedsCaptured {
                    ..
                })) => {
                    over_refund_count += 1;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert_eq!(ok_count, 1);
        assert_eq!(over_refund_count, 7);

        let final_payment = pool
            .read_tx::<_, SqlitePaymentError, _>(|tx| {
                SqlitePaymentStore::load_payment(tx, "pi-wal-1")
            })
            .expect("read")
            .expect("exists");
        assert_eq!(final_payment.pending_refund_minor, 600);
        assert_eq!(final_payment.refundable_minor().expect("headroom"), 400);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn sqlite_payment_pool_store_passes_shared_contract() {
        let pool = SqlitePool::open_in_memory().expect("pool");
        pool.migrate(&[payment_schema_migration(1)])
            .expect("migrate");
        let store = SqlitePaymentPoolStore::new(pool);
        crate::testing::contract::run_payment_contract(&store)
            .await
            .expect("sqlite payment store must pass shared contract");
    }
}
