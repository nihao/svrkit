//! Blanket [`PgPaymentTxExt`] capability-inverted PostgreSQL repository for `svrkit-payment`.
//!
//! - Global lock order **`payment_intents` -> `refund_intents`** across every refund path.
//! - Distinguishes CAS `version` conflicts ([`PaymentConflictError`] / `RetryClass::Transient`)
//!   from `400` validation errors ([`PaymentError::RefundExceedsCaptured`]).
//! - Eliminates `SELECT`-before-`INSERT` races via `INSERT ... ON CONFLICT DO NOTHING` + readback.
//! - Atomic single-TX [`PgPaymentRepo::ingest_and_converge_webhook`] verifying `payload_sha256`
//!   on conflict and converging payment/refund state in the same transaction.

use sqlx::PgConnection;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, RetryClass, SafeDiagnosticError,
    contains_corrupt_fact,
};
use svrkit_pg::{PgError, PgSchema, PgTimestamptz, PgTxEnv};
use uuid::Uuid;

use crate::intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE, PaymentConflictError,
    PaymentError, PaymentIntent, PaymentStatus, PaymentTransition, ProviderChargePayload,
    ProviderEventReceipt, ProviderRefundPayload, ProviderRefundStatus, ProviderWebhookPayload,
    REFUND_INTENTS_TABLE, RefundIntent, RefundStatus, RefundTransition, converge_payment,
    converge_refund, plan_create_payment, plan_create_refund, record_charge_outcome,
    record_refund_outcome, validate_id, validate_sha256_hex,
};

/// Errors produced by [`PgPaymentRepo`] PostgreSQL operations.
#[derive(Debug, thiserror::Error)]
pub enum PgPaymentError {
    #[error(transparent)]
    Payment(#[from] PaymentError),
    #[error(transparent)]
    Conflict(#[from] PaymentConflictError),
    #[error("corrupt payment persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error(transparent)]
    Pg(#[from] PgError),
}

impl SafeDiagnosticError for PgPaymentError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Payment(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Conflict(conflict) => conflict.retry_class(phase),
            Self::Pg(pg) => pg.retry_class(phase),
        }
    }
}

impl From<PgPaymentError> for ApplicationError {
    fn from(err: PgPaymentError) -> Self {
        match err {
            PgPaymentError::Payment(e) => e.into(),
            PgPaymentError::Conflict(e) => e.into(),
            PgPaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgPaymentError::Pg(pg) => pg.into(),
        }
    }
}

/// Outcome of atomic single-TX [`PgPaymentRepo::ingest_and_converge_webhook`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookIngestOutcome {
    receipt: ProviderEventReceipt,
    payment_transition: Option<PaymentTransition>,
    refund_transition: Option<RefundTransition>,
}

impl WebhookIngestOutcome {
    #[must_use]
    pub const fn receipt(&self) -> ProviderEventReceipt {
        self.receipt
    }

    #[must_use]
    pub const fn payment_transition(&self) -> Option<&PaymentTransition> {
        self.payment_transition.as_ref()
    }

    #[must_use]
    pub const fn refund_transition(&self) -> Option<&RefundTransition> {
        self.refund_transition.as_ref()
    }

    #[must_use]
    pub const fn is_duplicate(&self) -> bool {
        matches!(self.receipt, ProviderEventReceipt::Duplicate)
    }
}

/// Blanket PostgreSQL extension trait adding `tx.payment()` to every [`PgTxEnv`] implementation.
pub trait PgPaymentTxExt: PgTxEnv {
    /// Returns a transaction-scoped payment repository borrowing this transaction environment.
    fn payment(&mut self) -> PgPaymentRepo<'_, Self> {
        PgPaymentRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgPaymentTxExt for T {}

/// Transaction-scoped PostgreSQL repository for payment intents, refund intents, and webhooks.
pub struct PgPaymentRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

type PaymentRow = (
    Uuid,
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
    PgTimestamptz,
    PgTimestamptz,
);

type RefundRow = (
    Uuid,
    Uuid,
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    String,
    i64,
    PgTimestamptz,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgPaymentRepo<'_, E> {
    /// **Tx1**: Atomically and idempotently creates a [`PaymentIntent`] in `PendingSubmission`,
    /// generating a UUIDv7 `intent_id` via `PgTxEnv::id_generator()`.
    pub async fn create_payment_intent(
        &mut self,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
    ) -> Result<PaymentIntent, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let intent_id = self.env.id_generator().next_uuid_v7(now);
        self.create_payment_intent_with_id(intent_id, merchant_trade_no, provider, currency, amount)
            .await
    }

    /// **Tx1**: Atomically and idempotently creates a [`PaymentIntent`] using an explicit
    /// `intent_id`, avoiding `SELECT`-before-`INSERT` races via `ON CONFLICT DO NOTHING` + readback.
    pub async fn create_payment_intent_with_id(
        &mut self,
        intent_id: Uuid,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
    ) -> Result<PaymentIntent, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let planned = plan_create_payment(
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )?;
        let schema = self.env.default_schema().clone();
        let payments_tbl = schema
            .qualify_table(PAYMENT_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        let insert_sql = format!(
            "INSERT INTO {payments_tbl} (\
                intent_id, merchant_trade_no, provider, provider_trade_no, currency, \
                amount_minor, captured_minor, refunded_minor, pending_refund_minor, \
                status, version, created_at, updated_at\
             ) VALUES ($1, $2, $3, NULL, $4, $5, 0, 0, 0, 'pending_submission', 1, $6, $6) \
             ON CONFLICT DO NOTHING \
             RETURNING intent_id"
        );
        let inserted: Option<Uuid> = sqlx::query_scalar(&insert_sql)
            .bind(planned.intent_id())
            .bind(planned.merchant_trade_no())
            .bind(planned.provider())
            .bind(planned.currency().as_str())
            .bind(planned.amount().as_i64())
            .bind(now_pg)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if inserted.is_some() {
            return Ok(planned);
        }

        if let Some(existing) = self.load_payment_by_trade_no(merchant_trade_no).await? {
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

        Err(PgPaymentError::Payment(
            PaymentError::DuplicateMerchantTradeNo {
                merchant_trade_no: merchant_trade_no.to_owned(),
            },
        ))
    }

    /// Loads a [`PaymentIntent`] by `intent_id`.
    pub async fn load_payment(
        &mut self,
        intent_id: Uuid,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        let schema = self.env.default_schema().clone();
        let payments_tbl = schema
            .qualify_table(PAYMENT_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency, \
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor, \
                    status, version, created_at, updated_at \
             FROM {payments_tbl} \
             WHERE intent_id = $1"
        );
        let row: Option<PaymentRow> = sqlx::query_as(&sql)
            .bind(intent_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_payment_row).transpose()
    }

    /// Loads a [`PaymentIntent`] by immutable `merchant_trade_no`.
    pub async fn load_payment_by_trade_no(
        &mut self,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PgPaymentError> {
        let schema = self.env.default_schema().clone();
        let payments_tbl = schema
            .qualify_table(PAYMENT_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency, \
                    amount_minor, captured_minor, refunded_minor, pending_refund_minor, \
                    status, version, created_at, updated_at \
             FROM {payments_tbl} \
             WHERE merchant_trade_no = $1"
        );
        let row: Option<PaymentRow> = sqlx::query_as(&sql)
            .bind(merchant_trade_no)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_payment_row).transpose()
    }

    /// Loads a [`RefundIntent`] by immutable `merchant_refund_no`.
    pub async fn load_refund_by_no(
        &mut self,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PgPaymentError> {
        let schema = self.env.default_schema().clone();
        let refunds_tbl = schema
            .qualify_table(REFUND_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let sql = format!(
            "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no, \
                    provider, provider_refund_no, currency, amount_minor, \
                    status, version, created_at, updated_at \
             FROM {refunds_tbl} \
             WHERE merchant_refund_no = $1"
        );
        let row: Option<RefundRow> = sqlx::query_as(&sql)
            .bind(merchant_refund_no)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_refund_row).transpose()
    }

    /// **Tx2**: Records the outcome of the lock-free `create_charge` RPC.
    pub async fn record_charge_submission(
        &mut self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
    ) -> Result<PaymentTransition, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let Some(current) =
            lock_payment_by_trade_no(self.env.conn(), &schema, merchant_trade_no).await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_ref: merchant_trade_no.to_owned(),
            }));
        };
        let tr = record_charge_outcome(&current, provider_trade_no, unknown_outcome, now)?;
        if tr.effect() == ConvergenceEffect::Transitioned {
            persist_payment_update(self.env.conn(), &schema, current.version(), tr.next()).await?;
        }
        Ok(tr)
    }

    /// Atomically records an inbound `(provider, provider_event_id)` deduplication receipt and
    /// verifies `payload_sha256` on conflict (rejecting tampered duplicate deliveries!).
    pub async fn record_provider_event_once(
        &mut self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
    ) -> Result<ProviderEventReceipt, PgPaymentError> {
        validate_id(provider, "provider")?;
        validate_id(provider_event_id, "provider_event_id")?;
        validate_sha256_hex(payload_sha256, "payload_sha256")?;

        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let events_tbl = schema
            .qualify_table(PAYMENT_PROVIDER_EVENTS_TABLE)
            .map_err(PgError::from)?;

        let insert_sql = format!(
            "INSERT INTO {events_tbl} (provider, provider_event_id, payload_sha256, received_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (provider, provider_event_id) DO NOTHING \
             RETURNING provider_event_id"
        );
        let inserted: Option<String> = sqlx::query_scalar(&insert_sql)
            .bind(provider)
            .bind(provider_event_id)
            .bind(payload_sha256)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if inserted.is_some() {
            return Ok(ProviderEventReceipt::FirstSeen);
        }

        let select_sql = format!(
            "SELECT payload_sha256 FROM {events_tbl} \
             WHERE provider = $1 AND provider_event_id = $2"
        );
        let stored_sha: Option<String> = sqlx::query_scalar(&select_sql)
            .bind(provider)
            .bind(provider_event_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        match stored_sha {
            Some(existing) if existing.eq_ignore_ascii_case(payload_sha256) => {
                Ok(ProviderEventReceipt::Duplicate)
            }
            Some(_) => Err(PgPaymentError::Payment(
                PaymentError::WebhookPayloadHashMismatch {
                    provider: provider.to_owned(),
                    provider_event_id: provider_event_id.to_owned(),
                },
            )),
            None => Err(PgPaymentError::Corrupt(DataIntegrityError::new(
                PAYMENT_PROVIDER_EVENTS_TABLE,
                "provider_event_id",
                "conflicting webhook event disappeared inside transaction",
            ))),
        }
    }

    /// Monotonically converges a [`PaymentIntent`] against a [`ProviderChargePayload`].
    pub async fn converge_payment(
        &mut self,
        payload: &ProviderChargePayload,
    ) -> Result<PaymentTransition, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let Some(current) =
            lock_payment_by_trade_no(self.env.conn(), &schema, payload.merchant_trade_no()).await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_ref: payload.merchant_trade_no().to_owned(),
            }));
        };
        let tr = converge_payment(&current, payload, now)?;
        if tr.effect() == ConvergenceEffect::Transitioned {
            persist_payment_update(self.env.conn(), &schema, current.version(), tr.next()).await?;
        }
        Ok(tr)
    }

    /// **Refund Tx1**: Atomically reserves refund headroom (enforcing global lock order
    /// `payment_intents` -> `refund_intents`, `INSERT ... ON CONFLICT DO NOTHING` + readback, and
    /// separating CAS `version` conflicts from `RefundExceedsCaptured`), generating a UUIDv7
    /// `refund_id` via `PgTxEnv::id_generator()`.
    pub async fn reserve_refund(
        &mut self,
        payment_intent_id: Uuid,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
    ) -> Result<(PaymentIntent, RefundIntent), PgPaymentError> {
        let now = self.env.clock().now_ms();
        let refund_id = self.env.id_generator().next_uuid_v7(now);
        self.reserve_refund_with_id(payment_intent_id, refund_id, merchant_refund_no, amount)
            .await
    }

    /// **Refund Tx1**: Atomically reserves refund headroom using an explicit `refund_id`.
    pub async fn reserve_refund_with_id(
        &mut self,
        payment_intent_id: Uuid,
        refund_id: Uuid,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
    ) -> Result<(PaymentIntent, RefundIntent), PgPaymentError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();

        // Global lock order: ALWAYS lock payment_intents FIRST!
        let Some(payment) = lock_payment_by_id(self.env.conn(), &schema, payment_intent_id).await?
        else {
            return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                intent_ref: payment_intent_id.to_string(),
            }));
        };

        let planned = match plan_create_refund(&payment, refund_id, merchant_refund_no, amount, now)
        {
            Ok(tr) => tr,
            Err(
                err @ (PaymentError::RefundExceedsCaptured { .. }
                | PaymentError::PaymentNotRefundable { .. }),
            ) => {
                // Allow idempotent replay of an already-reserved refund even after headroom is full.
                if let Some(existing) = self.load_refund_by_no(merchant_refund_no).await? {
                    if existing.payment_intent_id() == payment_intent_id
                        && existing.amount() == amount
                    {
                        return Ok((payment, existing));
                    }
                    return Err(PgPaymentError::Payment(
                        PaymentError::DuplicateMerchantRefundNo {
                            merchant_refund_no: merchant_refund_no.to_owned(),
                        },
                    ));
                }
                return Err(PgPaymentError::Payment(err));
            }
            Err(err) => return Err(PgPaymentError::Payment(err)),
        };

        let refunds_tbl = schema
            .qualify_table(REFUND_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let payments_tbl = schema
            .qualify_table(PAYMENT_INTENTS_TABLE)
            .map_err(PgError::from)?;
        let refund = planned.refund();
        let next_payment = planned.next_payment();
        let now_pg = PgTimestamptz::from_epoch_ms(now);

        let insert_refund_sql = format!(
            "INSERT INTO {refunds_tbl} (\
                refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no, \
                provider, provider_refund_no, currency, amount_minor, \
                status, version, created_at, updated_at\
             ) VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, 'pending_submission', 1, $8, $8) \
             ON CONFLICT DO NOTHING \
             RETURNING refund_id"
        );
        let inserted: Option<Uuid> = sqlx::query_scalar(&insert_refund_sql)
            .bind(refund.refund_id())
            .bind(refund.payment_intent_id())
            .bind(refund.merchant_trade_no())
            .bind(refund.merchant_refund_no())
            .bind(refund.provider())
            .bind(refund.currency().as_str())
            .bind(refund.amount().as_i64())
            .bind(now_pg)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if inserted.is_none() {
            if let Some(existing) = self.load_refund_by_no(merchant_refund_no).await?
                && existing.payment_intent_id() == payment_intent_id
                && existing.amount() == amount
            {
                return Ok((payment, existing));
            }
            return Err(PgPaymentError::Payment(
                PaymentError::DuplicateMerchantRefundNo {
                    merchant_refund_no: merchant_refund_no.to_owned(),
                },
            ));
        }

        let expected_v = i64::try_from(payment.version()).map_err(|_| {
            PgError::InvalidConfig("payment version exceeds PostgreSQL BIGINT".to_owned())
        })?;
        let next_v = i64::try_from(next_payment.version()).map_err(|_| {
            PgError::InvalidConfig("next payment version exceeds PostgreSQL BIGINT".to_owned())
        })?;

        let update_payment_sql = format!(
            "UPDATE {payments_tbl} \
             SET pending_refund_minor = pending_refund_minor + $1, \
                 version = $2, \
                 updated_at = GREATEST(updated_at, $3) \
             WHERE intent_id = $4 \
               AND status = 'succeeded' \
               AND version = $5 \
               AND refunded_minor + pending_refund_minor + $1 <= captured_minor"
        );
        let res = sqlx::query(&update_payment_sql)
            .bind(amount.as_i64())
            .bind(next_v)
            .bind(now_pg)
            .bind(payment.intent_id())
            .bind(expected_v)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if res.rows_affected() == 0 {
            let latest = self.load_payment(payment_intent_id).await?;
            if let Some(cur) = latest {
                if cur.version() != payment.version() {
                    return Err(PgPaymentError::Conflict(PaymentConflictError::new(
                        PAYMENT_INTENTS_TABLE,
                        payment.intent_id(),
                        payment.version(),
                    )));
                }
                return Err(PgPaymentError::Payment(
                    PaymentError::RefundExceedsCaptured {
                        requested_minor: amount.as_i64(),
                        available_minor: cur.refundable_minor(),
                    },
                ));
            }
            return Err(PgPaymentError::Conflict(PaymentConflictError::new(
                PAYMENT_INTENTS_TABLE,
                payment.intent_id(),
                payment.version(),
            )));
        }

        Ok(planned.into_parts())
    }

    /// **Refund Tx2**: Records the outcome of the lock-free `create_refund` RPC (preserving
    /// `provider_refund_no` even on `OutcomeUnknown`), acquiring locks strictly in
    /// `payment_intents` -> `refund_intents` order.
    pub async fn record_refund_submission(
        &mut self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
    ) -> Result<RefundTransition, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let (payment, refund) =
            lock_payment_then_refund(self.env.conn(), &schema, merchant_refund_no).await?;
        let tr = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if tr.effect() == ConvergenceEffect::Transitioned {
            if tr.next_payment().version() != payment.version() {
                persist_payment_update(
                    self.env.conn(),
                    &schema,
                    payment.version(),
                    tr.next_payment(),
                )
                .await?;
            }
            persist_refund_update(self.env.conn(), &schema, refund.version(), tr.next_refund())
                .await?;
        }
        Ok(tr)
    }

    /// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`]
    /// atomically, acquiring locks strictly in `payment_intents` -> `refund_intents` order.
    pub async fn converge_refund(
        &mut self,
        payload: &ProviderRefundPayload,
    ) -> Result<RefundTransition, PgPaymentError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let (payment, refund) =
            lock_payment_then_refund(self.env.conn(), &schema, payload.merchant_refund_no())
                .await?;
        let tr = converge_refund(&payment, &refund, payload, now)?;
        if tr.effect() == ConvergenceEffect::Transitioned {
            if tr.next_payment().version() != payment.version() {
                persist_payment_update(
                    self.env.conn(),
                    &schema,
                    payment.version(),
                    tr.next_payment(),
                )
                .await?;
            }
            persist_refund_update(self.env.conn(), &schema, refund.version(), tr.next_refund())
                .await?;
        }
        Ok(tr)
    }

    /// Atomically deduplicates `(provider, provider_event_id)` (verifying `payload_sha256` on
    /// conflict and rejecting mismatched hashes!) AND converges the target payment or refund
    /// state in the **same PostgreSQL transaction**.
    pub async fn ingest_and_converge_webhook(
        &mut self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        payload: &ProviderWebhookPayload,
    ) -> Result<WebhookIngestOutcome, PgPaymentError> {
        let receipt = self
            .record_provider_event_once(provider, provider_event_id, payload_sha256)
            .await?;
        if receipt == ProviderEventReceipt::Duplicate {
            return Ok(WebhookIngestOutcome {
                receipt,
                payment_transition: None,
                refund_transition: None,
            });
        }

        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        match payload {
            ProviderWebhookPayload::Charge(charge) => {
                let Some(current) =
                    lock_payment_by_trade_no(self.env.conn(), &schema, charge.merchant_trade_no())
                        .await?
                else {
                    return Err(PgPaymentError::Payment(PaymentError::PaymentNotFound {
                        intent_ref: charge.merchant_trade_no().to_owned(),
                    }));
                };
                if current.provider() != provider {
                    return Err(PgPaymentError::Payment(
                        PaymentError::ProviderPayloadMismatch { field: "provider" },
                    ));
                }
                let tr = converge_payment(&current, charge, now)?;
                if tr.effect() == ConvergenceEffect::Transitioned {
                    persist_payment_update(self.env.conn(), &schema, current.version(), tr.next())
                        .await?;
                }
                Ok(WebhookIngestOutcome {
                    receipt,
                    payment_transition: Some(tr),
                    refund_transition: None,
                })
            }
            ProviderWebhookPayload::Refund(refund_payload) => {
                let (payment, refund) = lock_payment_then_refund(
                    self.env.conn(),
                    &schema,
                    refund_payload.merchant_refund_no(),
                )
                .await?;
                if payment.provider() != provider || refund.provider() != provider {
                    return Err(PgPaymentError::Payment(
                        PaymentError::ProviderPayloadMismatch { field: "provider" },
                    ));
                }
                let tr = converge_refund(&payment, &refund, refund_payload, now)?;
                if tr.effect() == ConvergenceEffect::Transitioned {
                    if tr.next_payment().version() != payment.version() {
                        persist_payment_update(
                            self.env.conn(),
                            &schema,
                            payment.version(),
                            tr.next_payment(),
                        )
                        .await?;
                    }
                    persist_refund_update(
                        self.env.conn(),
                        &schema,
                        refund.version(),
                        tr.next_refund(),
                    )
                    .await?;
                }
                Ok(WebhookIngestOutcome {
                    receipt,
                    payment_transition: None,
                    refund_transition: Some(tr),
                })
            }
        }
    }
}

/// Acquires locks in strict global order: `payment_intents` FIRST, then `refund_intents` SECOND.
async fn lock_payment_then_refund(
    conn: &mut PgConnection,
    schema: &PgSchema,
    merchant_refund_no: &str,
) -> Result<(PaymentIntent, RefundIntent), PgPaymentError> {
    let refunds_tbl = schema
        .qualify_table(REFUND_INTENTS_TABLE)
        .map_err(PgError::from)?;
    // Unlocked lookup of immutable FK parent `payment_intent_id`.
    let lookup_sql =
        format!("SELECT payment_intent_id FROM {refunds_tbl} WHERE merchant_refund_no = $1");
    let Some(payment_intent_id): Option<Uuid> = sqlx::query_scalar(&lookup_sql)
        .bind(merchant_refund_no)
        .fetch_optional(&mut *conn)
        .await
        .map_err(PgError::Database)?
    else {
        return Err(PgPaymentError::Payment(PaymentError::RefundNotFound {
            refund_ref: merchant_refund_no.to_owned(),
        }));
    };

    // 1. Lock parent payment_intents FIRST.
    let payment = lock_payment_by_id(conn, schema, payment_intent_id)
        .await?
        .ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "parent payment missing for refund",
            )
        })?;

    // 2. Lock child refund_intents SECOND.
    let refund = lock_refund_by_no(conn, schema, merchant_refund_no)
        .await?
        .ok_or_else(|| {
            PgPaymentError::Payment(PaymentError::RefundNotFound {
                refund_ref: merchant_refund_no.to_owned(),
            })
        })?;

    Ok((payment, refund))
}

async fn lock_payment_by_id(
    conn: &mut PgConnection,
    schema: &PgSchema,
    intent_id: Uuid,
) -> Result<Option<PaymentIntent>, PgPaymentError> {
    let payments_tbl = schema
        .qualify_table(PAYMENT_INTENTS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency, \
                amount_minor, captured_minor, refunded_minor, pending_refund_minor, \
                status, version, created_at, updated_at \
         FROM {payments_tbl} \
         WHERE intent_id = $1 \
         FOR UPDATE"
    );
    let row: Option<PaymentRow> = sqlx::query_as(&sql)
        .bind(intent_id)
        .fetch_optional(conn)
        .await
        .map_err(PgError::Database)?;
    row.map(decode_payment_row).transpose()
}

async fn lock_payment_by_trade_no(
    conn: &mut PgConnection,
    schema: &PgSchema,
    merchant_trade_no: &str,
) -> Result<Option<PaymentIntent>, PgPaymentError> {
    let payments_tbl = schema
        .qualify_table(PAYMENT_INTENTS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT intent_id, merchant_trade_no, provider, provider_trade_no, currency, \
                amount_minor, captured_minor, refunded_minor, pending_refund_minor, \
                status, version, created_at, updated_at \
         FROM {payments_tbl} \
         WHERE merchant_trade_no = $1 \
         FOR UPDATE"
    );
    let row: Option<PaymentRow> = sqlx::query_as(&sql)
        .bind(merchant_trade_no)
        .fetch_optional(conn)
        .await
        .map_err(PgError::Database)?;
    row.map(decode_payment_row).transpose()
}

async fn lock_refund_by_no(
    conn: &mut PgConnection,
    schema: &PgSchema,
    merchant_refund_no: &str,
) -> Result<Option<RefundIntent>, PgPaymentError> {
    let refunds_tbl = schema
        .qualify_table(REFUND_INTENTS_TABLE)
        .map_err(PgError::from)?;
    let sql = format!(
        "SELECT refund_id, payment_intent_id, merchant_trade_no, merchant_refund_no, \
                provider, provider_refund_no, currency, amount_minor, \
                status, version, created_at, updated_at \
         FROM {refunds_tbl} \
         WHERE merchant_refund_no = $1 \
         FOR UPDATE"
    );
    let row: Option<RefundRow> = sqlx::query_as(&sql)
        .bind(merchant_refund_no)
        .fetch_optional(conn)
        .await
        .map_err(PgError::Database)?;
    row.map(decode_refund_row).transpose()
}

async fn persist_payment_update(
    conn: &mut PgConnection,
    schema: &PgSchema,
    expected_version: u64,
    next: &PaymentIntent,
) -> Result<(), PgPaymentError> {
    let payments_tbl = schema
        .qualify_table(PAYMENT_INTENTS_TABLE)
        .map_err(PgError::from)?;
    let expected_v = i64::try_from(expected_version).map_err(|_| {
        PgError::InvalidConfig("expected payment version exceeds BIGINT".to_owned())
    })?;
    let next_v = i64::try_from(next.version())
        .map_err(|_| PgError::InvalidConfig("next payment version exceeds BIGINT".to_owned()))?;

    let sql = format!(
        "UPDATE {payments_tbl} \
         SET provider_trade_no = $1, \
             captured_minor = $2, \
             refunded_minor = $3, \
             pending_refund_minor = $4, \
             status = $5, \
             version = $6, \
             updated_at = GREATEST(updated_at, $7) \
         WHERE intent_id = $8 AND version = $9"
    );
    let res = sqlx::query(&sql)
        .bind(next.provider_trade_no())
        .bind(next.captured_minor())
        .bind(next.refunded_minor())
        .bind(next.pending_refund_minor())
        .bind(next.status().as_str())
        .bind(next_v)
        .bind(PgTimestamptz::from_epoch_ms(next.updated_at()))
        .bind(next.intent_id())
        .bind(expected_v)
        .execute(conn)
        .await
        .map_err(PgError::Database)?;

    if res.rows_affected() == 0 {
        return Err(PgPaymentError::Conflict(PaymentConflictError::new(
            PAYMENT_INTENTS_TABLE,
            next.intent_id(),
            expected_version,
        )));
    }
    Ok(())
}

async fn persist_refund_update(
    conn: &mut PgConnection,
    schema: &PgSchema,
    expected_version: u64,
    next: &RefundIntent,
) -> Result<(), PgPaymentError> {
    let refunds_tbl = schema
        .qualify_table(REFUND_INTENTS_TABLE)
        .map_err(PgError::from)?;
    let expected_v = i64::try_from(expected_version)
        .map_err(|_| PgError::InvalidConfig("expected refund version exceeds BIGINT".to_owned()))?;
    let next_v = i64::try_from(next.version())
        .map_err(|_| PgError::InvalidConfig("next refund version exceeds BIGINT".to_owned()))?;

    let sql = format!(
        "UPDATE {refunds_tbl} \
         SET provider_refund_no = $1, \
             status = $2, \
             version = $3, \
             updated_at = GREATEST(updated_at, $4) \
         WHERE refund_id = $5 AND version = $6"
    );
    let res = sqlx::query(&sql)
        .bind(next.provider_refund_no())
        .bind(next.status().as_str())
        .bind(next_v)
        .bind(PgTimestamptz::from_epoch_ms(next.updated_at()))
        .bind(next.refund_id())
        .bind(expected_v)
        .execute(conn)
        .await
        .map_err(PgError::Database)?;

    if res.rows_affected() == 0 {
        return Err(PgPaymentError::Conflict(PaymentConflictError::new(
            REFUND_INTENTS_TABLE,
            next.refund_id(),
            expected_version,
        )));
    }
    Ok(())
}

fn decode_payment_row(row: PaymentRow) -> Result<PaymentIntent, PgPaymentError> {
    let (
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no,
        currency_raw,
        amount_minor,
        captured_minor,
        refunded_minor,
        pending_refund_minor,
        status_raw,
        version_raw,
        created_at,
        updated_at,
    ) = row;
    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "currency",
            format!("invalid persisted currency `{currency_raw}`"),
        )
    })?;
    let amount = NonNegativeMinorAmount::new(amount_minor).map_err(|_| {
        DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "amount_minor",
            "negative persisted amount_minor",
        )
    })?;
    let status = PaymentStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "status",
            format!("unknown persisted payment status `{status_raw}`"),
        )
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(
            PAYMENT_INTENTS_TABLE,
            "version",
            "negative persisted version",
        )
    })?;
    Ok(PaymentIntent::try_from_persisted(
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
        created_at.as_epoch_ms(),
        updated_at.as_epoch_ms(),
    )?)
}

fn decode_refund_row(row: RefundRow) -> Result<RefundIntent, PgPaymentError> {
    let (
        refund_id,
        payment_intent_id,
        merchant_trade_no,
        merchant_refund_no,
        provider,
        provider_refund_no,
        currency_raw,
        amount_minor,
        status_raw,
        version_raw,
        created_at,
        updated_at,
    ) = row;
    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "currency",
            format!("invalid persisted currency `{currency_raw}`"),
        )
    })?;
    let amount = NonNegativeMinorAmount::new(amount_minor).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "amount_minor",
            "negative persisted refund amount_minor",
        )
    })?;
    let status = RefundStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "status",
            format!("unknown persisted refund status `{status_raw}`"),
        )
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "version",
            "negative persisted refund version",
        )
    })?;
    Ok(RefundIntent::try_from_persisted(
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
        created_at.as_epoch_ms(),
        updated_at.as_epoch_ms(),
    )?)
}
