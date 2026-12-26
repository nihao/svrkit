//! In-transaction SQLite/PostgreSQL payment & refund intent store ([`SqlPaymentStore`]).

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact,
};
use svrkit_db::{DbBackend, DbError, DbTx, Migration, query};

use crate::intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PaymentConvergence, PaymentError, PaymentIntent,
    ProviderChargeSnapshot, ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus,
    REFUND_INTENTS_TABLE, RefundConvergence, RefundIntent, converge_payment, converge_refund,
    plan_create_payment, plan_create_refund, record_charge_outcome, record_refund_outcome,
};

use super::codec::{decode_payment_row, decode_refund_row};
use super::ddl::PAYMENT_SCHEMA_DDL;

/// Protocol-agnostic errors returned by SQL payment persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum SqlPaymentError {
    #[error("{0}")]
    Payment(#[from] PaymentError),
    #[error("corrupt payment persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQL payment error: {0}")]
    Db(#[from] DbError),
}

impl From<SqlPaymentError> for ApplicationError {
    fn from(err: SqlPaymentError) -> Self {
        match err {
            SqlPaymentError::Payment(err) => Self::from(err),
            SqlPaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqlPaymentError::Db(err) => Self::from(err),
        }
    }
}

impl ClassifyRetry for SqlPaymentError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Payment(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Db(err) => err.retry_class(),
        }
    }
}

/// In-transaction SQLite/PostgreSQL payment & refund intent store operating on `&mut DbTx<'_>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqlPaymentStore;

impl SqlPaymentStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        PAYMENT_SCHEMA_DDL
    }

    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_payment_tables", PAYMENT_SCHEMA_DDL)
    }

    /// **Tx1**: Idempotently creates a [`PaymentIntent`] in `PendingSubmission`.
    pub async fn create_payment_intent(
        tx: &mut DbTx<'_>,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, SqlPaymentError> {
        let planned = plan_create_payment(
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )?;
        if let Some(existing) = Self::load_payment_by_trade_no(tx, merchant_trade_no).await? {
            if existing.provider() == provider
                && existing.currency() == currency
                && existing.amount() == amount
            {
                return Ok(existing);
            }
            return Err(SqlPaymentError::Payment(
                PaymentError::DuplicateMerchantTradeNo {
                    merchant_trade_no: merchant_trade_no.to_owned(),
                },
            ));
        }

        query(
            "INSERT INTO payment_intents (
                intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                status, version, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, $3, NULL, $4, $5, 0, 0, 0, 'pending_submission', 1, $6, $6)",
        )
        .bind(planned.intent_id())
        .bind(planned.merchant_trade_no())
        .bind(planned.provider())
        .bind(planned.currency().as_str())
        .bind(planned.amount().as_i64())
        .bind(now)
        .execute(tx)
        .await?;

        Ok(planned)
    }

    /// Loads a [`PaymentIntent`] by `intent_id`.
    pub async fn load_payment(
        tx: &mut DbTx<'_>,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, SqlPaymentError> {
        let row = query(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM payment_intents WHERE intent_id = $1",
        )
        .bind(intent_id)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_payment_row).transpose()
    }

    /// Loads a [`PaymentIntent`] by immutable `merchant_trade_no`.
    pub async fn load_payment_by_trade_no(
        tx: &mut DbTx<'_>,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, SqlPaymentError> {
        let row = query(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM payment_intents WHERE merchant_trade_no = $1",
        )
        .bind(merchant_trade_no)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_payment_row).transpose()
    }

    /// **Tx2**: Records the outcome of the lock-free `create_charge` RPC.
    pub async fn record_charge_submission(
        tx: &mut DbTx<'_>,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, SqlPaymentError> {
        let Some(current) = load_payment_by_trade_no_for_update(tx, merchant_trade_no).await?
        else {
            return Err(SqlPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: merchant_trade_no.to_owned(),
            }));
        };
        let conv = record_charge_outcome(&current, provider_trade_no, unknown_outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            persist_payment_update(tx, current.version(), &conv.next).await?;
        }
        Ok(conv)
    }

    /// Atomically records an inbound `(provider, provider_event_id)` deduplication receipt.
    pub async fn record_provider_event_once(
        tx: &mut DbTx<'_>,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, SqlPaymentError> {
        let res = query(
            "INSERT INTO payment_provider_events (
                provider, provider_event_id, payload_sha256, received_at_ms
             ) VALUES ($1, $2, $3, $4)
             ON CONFLICT (provider, provider_event_id) DO NOTHING",
        )
        .bind(provider)
        .bind(provider_event_id)
        .bind(payload_sha256)
        .bind(now)
        .execute(tx)
        .await?;

        if res.rows_affected() == 0 {
            Ok(ProviderEventReceipt::Duplicate)
        } else {
            Ok(ProviderEventReceipt::FirstSeen)
        }
    }

    /// Monotonically converges a [`PaymentIntent`] against a [`ProviderChargeSnapshot`].
    pub async fn converge_payment(
        tx: &mut DbTx<'_>,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, SqlPaymentError> {
        let Some(current) =
            load_payment_by_trade_no_for_update(tx, &snapshot.merchant_trade_no).await?
        else {
            return Err(SqlPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: snapshot.merchant_trade_no.clone(),
            }));
        };
        let conv = converge_payment(&current, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            persist_payment_update(tx, current.version(), &conv.next).await?;
        }
        Ok(conv)
    }

    /// **Refund Tx1**: Atomically reserves refund headroom guarded by conditional SQL update +
    /// `CHECK (refunded_minor + pending_refund_minor <= captured_minor)`.
    pub async fn reserve_refund_intent(
        tx: &mut DbTx<'_>,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), SqlPaymentError> {
        if let Some(existing) = Self::load_refund_by_no(tx, merchant_refund_no).await? {
            if existing.payment_intent_id() == payment_intent_id && existing.amount() == amount {
                let payment = Self::load_payment(tx, payment_intent_id)
                    .await?
                    .ok_or_else(|| {
                        DataIntegrityError::new(
                            PAYMENT_INTENTS_TABLE,
                            "intent_id",
                            "parent payment missing for existing refund",
                        )
                    })?;
                return Ok((payment, existing));
            }
            return Err(SqlPaymentError::Payment(
                PaymentError::DuplicateMerchantRefundNo {
                    merchant_refund_no: merchant_refund_no.to_owned(),
                },
            ));
        }

        let Some(payment) = load_payment_for_update(tx, payment_intent_id).await? else {
            return Err(SqlPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: payment_intent_id.to_owned(),
            }));
        };
        let (next_payment, refund) =
            plan_create_refund(&payment, refund_id, merchant_refund_no, amount, now)?;

        let res = query(
            "UPDATE payment_intents
             SET pending_refund_minor = pending_refund_minor + $1,
                 version = $2,
                 updated_at_ms = $3
             WHERE intent_id = $4
               AND status = 'succeeded'
               AND version = $5
               AND refunded_minor + pending_refund_minor + $1 <= captured_minor",
        )
        .bind(amount.as_i64())
        .bind(i64::try_from(next_payment.version()).unwrap_or(i64::MAX))
        .bind(now)
        .bind(payment.intent_id())
        .bind(i64::try_from(payment.version()).unwrap_or(i64::MAX))
        .execute(tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(SqlPaymentError::Payment(
                PaymentError::RefundExceedsCaptured {
                    requested_minor: amount.as_i64(),
                    available_minor: payment.refundable_minor(),
                },
            ));
        }

        query(
            "INSERT INTO refund_intents (
                refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                provider, provider_refund_no, currency, amount_minor,
                status, version, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, 'pending_submission', 1, $8, $8)",
        )
        .bind(refund.refund_id())
        .bind(refund.payment_intent_id())
        .bind(refund.merchant_trade_no())
        .bind(refund.merchant_refund_no())
        .bind(refund.provider())
        .bind(refund.currency().as_str())
        .bind(refund.amount().as_i64())
        .bind(now)
        .execute(tx)
        .await?;

        Ok((next_payment, refund))
    }

    /// Loads a [`RefundIntent`] by immutable `merchant_refund_no`.
    pub async fn load_refund_by_no(
        tx: &mut DbTx<'_>,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, SqlPaymentError> {
        let row = query(
            "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                    provider, provider_refund_no, currency, amount_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM refund_intents WHERE merchant_refund_no = $1",
        )
        .bind(merchant_refund_no)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_refund_row).transpose()
    }

    /// **Refund Tx2**: Records the outcome of the lock-free `create_refund` RPC.
    pub async fn record_refund_submission(
        tx: &mut DbTx<'_>,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, SqlPaymentError> {
        let Some(refund) = load_refund_by_no_for_update(tx, merchant_refund_no).await? else {
            return Err(SqlPaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: merchant_refund_no.to_owned(),
            }));
        };
        let payment = load_payment_for_update(tx, refund.payment_intent_id())
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    PAYMENT_INTENTS_TABLE,
                    "intent_id",
                    "parent payment missing for refund",
                )
            })?;
        let conv = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                persist_payment_update(tx, payment.version(), &conv.next_payment).await?;
            }
            persist_refund_update(tx, refund.version(), &conv.next_refund).await?;
        }
        Ok(conv)
    }

    /// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`]
    /// atomically inside `tx`.
    pub async fn converge_refund(
        tx: &mut DbTx<'_>,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, SqlPaymentError> {
        let Some(refund) = load_refund_by_no_for_update(tx, &snapshot.merchant_refund_no).await?
        else {
            return Err(SqlPaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: snapshot.merchant_refund_no.clone(),
            }));
        };
        let payment = load_payment_for_update(tx, refund.payment_intent_id())
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    PAYMENT_INTENTS_TABLE,
                    "intent_id",
                    "parent payment missing for refund",
                )
            })?;
        let conv = converge_refund(&payment, &refund, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                persist_payment_update(tx, payment.version(), &conv.next_payment).await?;
            }
            persist_refund_update(tx, refund.version(), &conv.next_refund).await?;
        }
        Ok(conv)
    }
}

async fn load_payment_for_update(
    tx: &mut DbTx<'_>,
    intent_id: &str,
) -> Result<Option<PaymentIntent>, SqlPaymentError> {
    if tx.backend() == DbBackend::Postgres {
        let row = query(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM payment_intents WHERE intent_id = $1 FOR UPDATE",
        )
        .bind(intent_id)
        .fetch_optional(tx)
        .await?;
        return row.as_ref().map(decode_payment_row).transpose();
    }
    SqlPaymentStore::load_payment(tx, intent_id).await
}

async fn load_payment_by_trade_no_for_update(
    tx: &mut DbTx<'_>,
    merchant_trade_no: &str,
) -> Result<Option<PaymentIntent>, SqlPaymentError> {
    if tx.backend() == DbBackend::Postgres {
        let row = query(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM payment_intents WHERE merchant_trade_no = $1 FOR UPDATE",
        )
        .bind(merchant_trade_no)
        .fetch_optional(tx)
        .await?;
        return row.as_ref().map(decode_payment_row).transpose();
    }
    SqlPaymentStore::load_payment_by_trade_no(tx, merchant_trade_no).await
}

async fn load_refund_by_no_for_update(
    tx: &mut DbTx<'_>,
    merchant_refund_no: &str,
) -> Result<Option<RefundIntent>, SqlPaymentError> {
    if tx.backend() == DbBackend::Postgres {
        let row = query(
            "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                    provider, provider_refund_no, currency, amount_minor,
                    status, version, created_at_ms, updated_at_ms
             FROM refund_intents WHERE merchant_refund_no = $1 FOR UPDATE",
        )
        .bind(merchant_refund_no)
        .fetch_optional(tx)
        .await?;
        return row.as_ref().map(decode_refund_row).transpose();
    }
    SqlPaymentStore::load_refund_by_no(tx, merchant_refund_no).await
}

async fn persist_payment_update(
    tx: &mut DbTx<'_>,
    expected_version: u64,
    next: &PaymentIntent,
) -> Result<(), SqlPaymentError> {
    let res = query(
        "UPDATE payment_intents
         SET provider_trade_no = $1,
             captured_minor = $2,
             refunded_minor = $3,
             pending_refund_minor = $4,
             status = $5,
             version = $6,
             updated_at_ms = $7
         WHERE intent_id = $8 AND version = $9",
    )
    .bind(next.provider_trade_no())
    .bind(next.captured_minor())
    .bind(next.refunded_minor())
    .bind(next.pending_refund_minor())
    .bind(next.status().as_str())
    .bind(i64::try_from(next.version()).unwrap_or(i64::MAX))
    .bind(next.updated_at())
    .bind(next.intent_id())
    .bind(i64::try_from(expected_version).unwrap_or(i64::MAX))
    .execute(tx)
    .await?;

    if res.rows_affected() == 0 {
        return Err(SqlPaymentError::Corrupt(DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "version",
            "payment intent version diverged inside write transaction",
        )));
    }
    Ok(())
}

async fn persist_refund_update(
    tx: &mut DbTx<'_>,
    expected_version: u64,
    next: &RefundIntent,
) -> Result<(), SqlPaymentError> {
    let res = query(
        "UPDATE refund_intents
         SET provider_refund_no = $1,
             status = $2,
             version = $3,
             updated_at_ms = $4
         WHERE refund_id = $5 AND version = $6",
    )
    .bind(next.provider_refund_no())
    .bind(next.status().as_str())
    .bind(i64::try_from(next.version()).unwrap_or(i64::MAX))
    .bind(next.updated_at())
    .bind(next.refund_id())
    .bind(i64::try_from(expected_version).unwrap_or(i64::MAX))
    .execute(tx)
    .await?;

    if res.rows_affected() == 0 {
        return Err(SqlPaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "version",
            "refund intent version diverged inside write transaction",
        )));
    }
    Ok(())
}
