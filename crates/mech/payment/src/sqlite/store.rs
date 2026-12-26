//! In-transaction SQLite payment & refund intent store (`SqlitePaymentStore`).

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};
use svrkit_sqlite::{Migration, SqliteError, classify_sqlite_error_chain};

use crate::intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PaymentConvergence, PaymentError, PaymentIntent,
    ProviderChargeSnapshot, ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus,
    REFUND_INTENTS_TABLE, RefundConvergence, RefundIntent, converge_payment, converge_refund,
    plan_create_payment, plan_create_refund, record_charge_outcome, record_refund_outcome,
};

use super::codec::{extract_payment_row, extract_refund_row, parse_payment_row, parse_refund_row};
use super::ddl::PAYMENT_SCHEMA_DDL;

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
            if existing.provider() == provider
                && existing.currency() == currency
                && existing.amount() == amount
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
                planned.intent_id(),
                planned.merchant_trade_no(),
                planned.provider(),
                planned.currency().as_str(),
                planned.amount().as_i64(),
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
            persist_payment_update(tx, current.version(), &conv.next)?;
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
            persist_payment_update(tx, current.version(), &conv.next)?;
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
            if existing.payment_intent_id() == payment_intent_id && existing.amount() == amount {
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
                i64::try_from(next_payment.version()).unwrap_or(i64::MAX),
                now.as_millis(),
                payment.intent_id(),
                i64::try_from(payment.version()).unwrap_or(i64::MAX),
            ],
        )?;
        if updated == 0 {
            let available = payment.refundable_minor();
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
                refund.refund_id(),
                refund.payment_intent_id(),
                refund.merchant_trade_no(),
                refund.merchant_refund_no(),
                refund.provider(),
                refund.currency().as_str(),
                refund.amount().as_i64(),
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
        let payment = Self::load_payment(tx, refund.payment_intent_id())?.ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "parent payment missing for refund",
            )
        })?;
        let conv = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                persist_payment_update(tx, payment.version(), &conv.next_payment)?;
            }
            persist_refund_update(tx, refund.version(), &conv.next_refund)?;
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
        let payment = Self::load_payment(tx, refund.payment_intent_id())?.ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "parent payment missing for refund",
            )
        })?;
        let conv = converge_refund(&payment, &refund, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                persist_payment_update(tx, payment.version(), &conv.next_payment)?;
            }
            persist_refund_update(tx, refund.version(), &conv.next_refund)?;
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
            next.provider_trade_no(),
            next.captured_minor(),
            next.refunded_minor(),
            next.pending_refund_minor(),
            next.status().as_str(),
            i64::try_from(next.version()).unwrap_or(i64::MAX),
            next.updated_at().as_millis(),
            next.intent_id(),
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
            next.provider_refund_no(),
            next.status().as_str(),
            i64::try_from(next.version()).unwrap_or(i64::MAX),
            next.updated_at().as_millis(),
            next.refund_id(),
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
