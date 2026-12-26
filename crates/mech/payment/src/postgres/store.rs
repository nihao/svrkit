//! Schema-qualified PostgreSQL payment & refund intent store (`PgPaymentStore`).

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_postgres::sqlx::{self, Postgres, Transaction};
use svrkit_postgres::{
    IdentifierError, PgTimestamp, QualifiedTable, classify_sqlx_error, validate_pg_identifier,
};

use crate::intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE, PaymentConvergence,
    PaymentError, PaymentIntent, ProviderChargeSnapshot, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, REFUND_INTENTS_TABLE, RefundConvergence,
    RefundIntent, converge_payment, converge_refund, plan_create_payment, plan_create_refund,
    record_charge_outcome, record_refund_outcome,
};

use super::codec::{PgPaymentRow, PgRefundRow, parse_pg_payment_row, parse_pg_refund_row};
use super::ddl::build_payment_schema_ddl;

/// Protocol-agnostic errors returned by PostgreSQL payment persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum PgPaymentError {
    #[error("{0}")]
    Payment(#[from] PaymentError),
    #[error("corrupt payment persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL payment error: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<PgPaymentError> for svrkit_core::ApplicationError {
    fn from(err: PgPaymentError) -> Self {
        use svrkit_core::{ErrorKind, RetryClass};
        match err {
            PgPaymentError::Payment(err) => Self::from(err),
            PgPaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgPaymentError::Database(raw) => match svrkit_postgres::classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgPaymentError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgPaymentError::Database(raw))
                }
            },
        }
    }
}

impl ClassifyRetry for PgPaymentError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Payment(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Database(err) => classify_sqlx_error(err),
        }
    }
}

/// Schema-qualified PostgreSQL payment & refund intent store operating within caller transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPaymentStore {
    schema: String,
    payments_table: QualifiedTable,
    refunds_table: QualifiedTable,
    events_table: QualifiedTable,
}

impl PgPaymentStore {
    /// Constructs a payment store scoped to `schema`.
    pub fn new(schema: &str) -> Result<Self, IdentifierError> {
        validate_pg_identifier(schema)?;
        Ok(Self {
            schema: schema.to_owned(),
            payments_table: QualifiedTable::new(schema, PAYMENT_INTENTS_TABLE)?,
            refunds_table: QualifiedTable::new(schema, REFUND_INTENTS_TABLE)?,
            events_table: QualifiedTable::new(schema, PAYMENT_PROVIDER_EVENTS_TABLE)?,
        })
    }

    fn q_payments(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.payments_table.schema(),
            self.payments_table.table()
        )
    }

    fn q_refunds(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.refunds_table.schema(),
            self.refunds_table.table()
        )
    }

    fn q_events(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.events_table.schema(),
            self.events_table.table()
        )
    }

    /// Generates explicit schema-qualified DDL safe under hardened `search_path = pg_catalog`.
    #[must_use]
    pub fn schema_ddl(&self) -> String {
        build_payment_schema_ddl(
            &self.schema,
            &self.q_payments(),
            &self.q_refunds(),
            &self.q_events(),
        )
    }

    /// **Tx1**: Idempotently creates a [`PaymentIntent`] in `PendingSubmission`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain parameters for Tx1 intent creation"
    )]
    pub async fn create_payment_intent(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, PgPaymentError> {
        let planned = plan_create_payment(
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )?;
        if let Some(existing) = self
            .load_payment_by_trade_no_inner(tx, merchant_trade_no, false)
            .await?
        {
            if existing.provider() == provider
                && existing.currency() == currency
                && existing.amount() == amount
            {
                return Ok(existing);
            }
            return Err(PgPaymentError::Payment(
                PaymentError::DuplicateMerchantTradeNo {
                    merchant_trade_no: merchant_trade_no.to_owned(),
                },
            ));
        }

        let qp = self.q_payments();
        let sql = format!(
            "INSERT INTO {qp} (
                intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                status, version, created_at, updated_at
             ) VALUES ($1, $2, $3, NULL, $4, $5, 0, 0, 0, 'pending_submission', 1, $6, $6)"
        );
        let ts = PgTimestamp::new(now.to_micros());
        sqlx::query(&sql)
            .bind(planned.intent_id())
            .bind(planned.merchant_trade_no())
            .bind(planned.provider())
            .bind(planned.currency().as_str())
            .bind(planned.amount().as_i64())
            .bind(ts)
            .execute(&mut **tx)
            .await?;
        Ok(planned)
    }

    /// Loads a [`PaymentIntent`] by `intent_id`.
    pub async fn load_payment(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        self.load_payment_inner(tx, intent_id, false).await
    }

    /// Loads a [`PaymentIntent`] by `merchant_trade_no`.
    pub async fn load_payment_by_trade_no(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        self.load_payment_by_trade_no_inner(tx, merchant_trade_no, false)
            .await
    }

    /// Loads a [`RefundIntent`] by `merchant_refund_no`.
    pub async fn load_refund_by_no(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PgPaymentError> {
        self.load_refund_by_no_inner(tx, merchant_refund_no, false)
            .await
    }

    /// **Tx2**: Records the outcome of the lock-free `create_charge` RPC (`FOR UPDATE`).
    pub async fn record_charge_submission(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PgPaymentError> {
        let Some(current) = self
            .load_payment_by_trade_no_inner(tx, merchant_trade_no, true)
            .await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: merchant_trade_no.to_owned(),
            }));
        };
        let conv = record_charge_outcome(&current, provider_trade_no, unknown_outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            self.persist_payment_update(tx, current.version(), &conv.next)
                .await?;
        }
        Ok(conv)
    }

    /// Atomically deduplicates `(provider, provider_event_id)` inside `tx`.
    pub async fn record_provider_event_once(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, PgPaymentError> {
        let qe = self.q_events();
        let sql = format!(
            "INSERT INTO {qe} (provider, provider_event_id, payload_sha256, received_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (provider, provider_event_id) DO NOTHING"
        );
        let res = sqlx::query(&sql)
            .bind(provider)
            .bind(provider_event_id)
            .bind(payload_sha256)
            .bind(PgTimestamp::new(now.to_micros()))
            .execute(&mut **tx)
            .await?;
        if res.rows_affected() == 0 {
            Ok(ProviderEventReceipt::Duplicate)
        } else {
            Ok(ProviderEventReceipt::FirstSeen)
        }
    }

    /// Monotonically converges a [`PaymentIntent`] under `FOR UPDATE` row lock.
    pub async fn converge_payment(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PgPaymentError> {
        let Some(current) = self
            .load_payment_by_trade_no_inner(tx, &snapshot.merchant_trade_no, true)
            .await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: snapshot.merchant_trade_no.clone(),
            }));
        };
        let conv = converge_payment(&current, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            self.persist_payment_update(tx, current.version(), &conv.next)
                .await?;
        }
        Ok(conv)
    }

    /// **Refund Tx1**: Acquires `SELECT ... FOR UPDATE` on `payment_intents`, checks cumulative
    /// refund headroom, reserves `pending_refund_minor`, and inserts the `RefundIntent`.
    pub async fn reserve_refund_intent(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), PgPaymentError> {
        // Lock parent payment first (consistent parent -> child lock ordering).
        let Some(payment) = self.load_payment_inner(tx, payment_intent_id, true).await? else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_id: payment_intent_id.to_owned(),
            }));
        };

        if let Some(existing) = self
            .load_refund_by_no_inner(tx, merchant_refund_no, false)
            .await?
        {
            if existing.payment_intent_id() == payment_intent_id && existing.amount() == amount {
                return Ok((payment, existing));
            }
            return Err(PgPaymentError::Payment(
                PaymentError::DuplicateMerchantRefundNo {
                    merchant_refund_no: merchant_refund_no.to_owned(),
                },
            ));
        }

        let (next_payment, refund) =
            plan_create_refund(&payment, refund_id, merchant_refund_no, amount, now)?;
        self.persist_payment_update(tx, payment.version(), &next_payment)
            .await?;

        let qr = self.q_refunds();
        let sql = format!(
            "INSERT INTO {qr} (
                refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                provider, provider_refund_no, currency, amount_minor,
                status, version, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, 'pending_submission', 1, $8, $8)"
        );
        let ts = PgTimestamp::new(now.to_micros());
        sqlx::query(&sql)
            .bind(refund.refund_id())
            .bind(refund.payment_intent_id())
            .bind(refund.merchant_trade_no())
            .bind(refund.merchant_refund_no())
            .bind(refund.provider())
            .bind(refund.currency().as_str())
            .bind(refund.amount().as_i64())
            .bind(ts)
            .execute(&mut **tx)
            .await?;
        Ok((next_payment, refund))
    }

    /// **Refund Tx2**: Records the outcome of the lock-free `create_refund` RPC under parent ->
    /// child `FOR UPDATE` locks.
    pub async fn record_refund_submission(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, PgPaymentError> {
        let Some(payment_id) = self
            .lookup_refund_payment_id(tx, merchant_refund_no)
            .await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: merchant_refund_no.to_owned(),
            }));
        };
        let payment = self
            .load_payment_inner(tx, &payment_id, true)
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    PAYMENT_INTENTS_TABLE,
                    "intent_id",
                    "parent payment missing for refund",
                )
            })?;
        let refund = self
            .load_refund_by_no_inner(tx, merchant_refund_no, true)
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    REFUND_INTENTS_TABLE,
                    "merchant_refund_no",
                    "refund row vanished inside transaction",
                )
            })?;
        let conv = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                self.persist_payment_update(tx, payment.version(), &conv.next_payment)
                    .await?;
            }
            self.persist_refund_update(tx, refund.version(), &conv.next_refund)
                .await?;
        }
        Ok(conv)
    }

    /// Monotonically converges a [`RefundIntent`] and parent [`PaymentIntent`] under parent ->
    /// child `FOR UPDATE` row locks.
    pub async fn converge_refund(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, PgPaymentError> {
        let Some(payment_id) = self
            .lookup_refund_payment_id(tx, &snapshot.merchant_refund_no)
            .await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::RefundNotFound {
                refund_id: snapshot.merchant_refund_no.clone(),
            }));
        };
        let payment = self
            .load_payment_inner(tx, &payment_id, true)
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    PAYMENT_INTENTS_TABLE,
                    "intent_id",
                    "parent payment missing for refund",
                )
            })?;
        let refund = self
            .load_refund_by_no_inner(tx, &snapshot.merchant_refund_no, true)
            .await?
            .ok_or_else(|| {
                DataIntegrityError::new(
                    REFUND_INTENTS_TABLE,
                    "merchant_refund_no",
                    "refund row vanished inside transaction",
                )
            })?;
        let conv = converge_refund(&payment, &refund, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            if conv.next_payment.version() != payment.version() {
                self.persist_payment_update(tx, payment.version(), &conv.next_payment)
                    .await?;
            }
            self.persist_refund_update(tx, refund.version(), &conv.next_refund)
                .await?;
        }
        Ok(conv)
    }

    async fn load_payment_inner(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        intent_id: &str,
        for_update: bool,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        let qp = self.q_payments();
        let lock = if for_update { " FOR UPDATE" } else { "" };
        let sql = format!(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at, updated_at
             FROM {qp} WHERE intent_id = $1{lock}"
        );
        let row: Option<PgPaymentRow> = sqlx::query_as(&sql)
            .bind(intent_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_payment_row).transpose()
    }

    async fn load_payment_by_trade_no_inner(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_trade_no: &str,
        for_update: bool,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        let qp = self.q_payments();
        let lock = if for_update { " FOR UPDATE" } else { "" };
        let sql = format!(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency,
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor,
                    status, version, created_at, updated_at
             FROM {qp} WHERE merchant_trade_no = $1{lock}"
        );
        let row: Option<PgPaymentRow> = sqlx::query_as(&sql)
            .bind(merchant_trade_no)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_payment_row).transpose()
    }

    async fn lookup_refund_payment_id(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_refund_no: &str,
    ) -> Result<Option<String>, PgPaymentError> {
        let qr = self.q_refunds();
        let sql = format!("SELECT payment_intent_id FROM {qr} WHERE merchant_refund_no = $1");
        let id: Option<String> = sqlx::query_scalar(&sql)
            .bind(merchant_refund_no)
            .fetch_optional(&mut **tx)
            .await?;
        Ok(id)
    }

    async fn load_refund_by_no_inner(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        merchant_refund_no: &str,
        for_update: bool,
    ) -> Result<Option<RefundIntent>, PgPaymentError> {
        let qr = self.q_refunds();
        let lock = if for_update { " FOR UPDATE" } else { "" };
        let sql = format!(
            "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no,
                    provider, provider_refund_no, currency, amount_minor,
                    status, version, created_at, updated_at
             FROM {qr} WHERE merchant_refund_no = $1{lock}"
        );
        let row: Option<PgRefundRow> = sqlx::query_as(&sql)
            .bind(merchant_refund_no)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(parse_pg_refund_row).transpose()
    }

    async fn persist_payment_update(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        expected_version: u64,
        next: &PaymentIntent,
    ) -> Result<(), PgPaymentError> {
        let qp = self.q_payments();
        let sql = format!(
            "UPDATE {qp}
             SET provider_trade_no = $1,
                 captured_minor = $2,
                 refunded_minor = $3,
                 pending_refund_minor = $4,
                 status = $5,
                 version = $6,
                 updated_at = $7
             WHERE intent_id = $8 AND version = $9"
        );
        let res = sqlx::query(&sql)
            .bind(next.provider_trade_no())
            .bind(next.captured_minor())
            .bind(next.refunded_minor())
            .bind(next.pending_refund_minor())
            .bind(next.status().as_str())
            .bind(i64::try_from(next.version()).unwrap_or(i64::MAX))
            .bind(PgTimestamp::new(next.updated_at().to_micros()))
            .bind(next.intent_id())
            .bind(i64::try_from(expected_version).unwrap_or(i64::MAX))
            .execute(&mut **tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(PgPaymentError::Corrupt(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "version",
                "payment intent version diverged inside FOR UPDATE transaction",
            )));
        }
        Ok(())
    }

    async fn persist_refund_update(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        expected_version: u64,
        next: &RefundIntent,
    ) -> Result<(), PgPaymentError> {
        let qr = self.q_refunds();
        let sql = format!(
            "UPDATE {qr}
             SET provider_refund_no = $1,
                 status = $2,
                 version = $3,
                 updated_at = $4
             WHERE refund_id = $5 AND version = $6"
        );
        let res = sqlx::query(&sql)
            .bind(next.provider_refund_no())
            .bind(next.status().as_str())
            .bind(i64::try_from(next.version()).unwrap_or(i64::MAX))
            .bind(PgTimestamp::new(next.updated_at().to_micros()))
            .bind(next.refund_id())
            .bind(i64::try_from(expected_version).unwrap_or(i64::MAX))
            .execute(&mut **tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(PgPaymentError::Corrupt(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "version",
                "refund intent version diverged inside FOR UPDATE transaction",
            )));
        }
        Ok(())
    }
}
