//! Pool-backed PostgreSQL [`PaymentStore`] adapter (`PgPaymentPoolStore`).

use svrkit_core::EpochMs;
use svrkit_core::RetryClass;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_postgres::classify_sqlx_error;
use svrkit_postgres::sqlx::PgPool;

use crate::intent::{
    PaymentConvergence, PaymentIntent, ProviderChargeSnapshot, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence, RefundIntent,
};
use crate::port::{PaymentStore, PaymentStoreError};

use super::store::{PgPaymentError, PgPaymentStore};

impl From<PgPaymentError> for PaymentStoreError {
    fn from(err: PgPaymentError) -> Self {
        match err {
            PgPaymentError::Payment(err) => Self::Payment(err),
            PgPaymentError::Corrupt(fact) => Self::Corrupt(fact),
            PgPaymentError::Database(raw) => match classify_sqlx_error(&raw) {
                RetryClass::Transient => Self::unavailable(raw.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(raw.to_string())
                }
            },
        }
    }
}

/// Pool-backed PostgreSQL payment adapter implementing [`PaymentStore`] with atomic per-operation
/// transactions.
#[derive(Debug, Clone)]
pub struct PgPaymentPoolStore {
    pool: PgPool,
    store: PgPaymentStore,
}

impl PgPaymentPoolStore {
    /// Wraps `pool` and schema-qualified `store` for atomic [`PaymentStore`] operations.
    #[must_use]
    pub const fn new(pool: PgPool, store: PgPaymentStore) -> Self {
        Self { pool, store }
    }
}

impl PaymentStore for PgPaymentPoolStore {
    async fn create_payment_intent(
        &self,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .create_payment_intent(
                &mut tx,
                intent_id,
                merchant_trade_no,
                provider,
                currency,
                amount,
                now,
            )
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn load_payment(
        &self,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self.store.load_payment(&mut tx, intent_id).await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn load_payment_by_trade_no(
        &self,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .load_payment_by_trade_no(&mut tx, merchant_trade_no)
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn record_charge_submission(
        &self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .record_charge_submission(
                &mut tx,
                merchant_trade_no,
                provider_trade_no,
                unknown_outcome,
                now,
            )
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn record_provider_event_once(
        &self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .record_provider_event_once(&mut tx, provider, provider_event_id, payload_sha256, now)
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn converge_payment(
        &self,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self.store.converge_payment(&mut tx, snapshot, now).await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn reserve_refund_intent(
        &self,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .reserve_refund_intent(
                &mut tx,
                payment_intent_id,
                refund_id,
                merchant_refund_no,
                amount,
                now,
            )
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn load_refund_by_no(
        &self,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .load_refund_by_no(&mut tx, merchant_refund_no)
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn record_refund_submission(
        &self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self
            .store
            .record_refund_submission(
                &mut tx,
                merchant_refund_no,
                provider_refund_no,
                outcome,
                now,
            )
            .await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }

    async fn converge_refund(
        &self,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgPaymentError::Database)?;
        let out = self.store.converge_refund(&mut tx, snapshot, now).await?;
        tx.commit().await.map_err(PgPaymentError::Database)?;
        Ok(out)
    }
}
