//! Pool-backed SQLite/PostgreSQL [`PaymentStore`] adapter ([`SqlPaymentPoolStore`]).

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry as _, EpochMs, RetryClass};
use svrkit_db::Db;

use crate::intent::{
    PaymentConvergence, PaymentIntent, ProviderChargeSnapshot, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence, RefundIntent,
};
use crate::port::{PaymentStore, PaymentStoreError};

use super::store::{SqlPaymentError, SqlPaymentStore};

impl From<SqlPaymentError> for PaymentStoreError {
    fn from(err: SqlPaymentError) -> Self {
        match err {
            SqlPaymentError::Payment(err) => Self::Payment(err),
            SqlPaymentError::Corrupt(fact) => Self::Corrupt(fact),
            SqlPaymentError::Db(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite/PostgreSQL payment adapter implementing [`PaymentStore`].
#[derive(Debug, Clone)]
pub struct SqlPaymentPoolStore {
    db: Db,
}

impl SqlPaymentPoolStore {
    #[must_use]
    pub const fn new(db: Db) -> Self {
        Self { db }
    }
}

impl PaymentStore for SqlPaymentPoolStore {
    async fn create_payment_intent(
        &self,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::create_payment_intent(
            &mut tx,
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }

    async fn load_payment(
        &self,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlPaymentError::from)?;
        Ok(SqlPaymentStore::load_payment(&mut tx, intent_id).await?)
    }

    async fn load_payment_by_trade_no(
        &self,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlPaymentError::from)?;
        Ok(SqlPaymentStore::load_payment_by_trade_no(&mut tx, merchant_trade_no).await?)
    }

    async fn record_charge_submission(
        &self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::record_charge_submission(
            &mut tx,
            merchant_trade_no,
            provider_trade_no,
            unknown_outcome,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }

    async fn record_provider_event_once(
        &self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> Result<ProviderEventReceipt, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::record_provider_event_once(
            &mut tx,
            provider,
            provider_event_id,
            payload_sha256,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }

    async fn converge_payment(
        &self,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::converge_payment(&mut tx, snapshot, now).await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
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
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::reserve_refund_intent(
            &mut tx,
            payment_intent_id,
            refund_id,
            merchant_refund_no,
            amount,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }

    async fn load_refund_by_no(
        &self,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PaymentStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlPaymentError::from)?;
        Ok(SqlPaymentStore::load_refund_by_no(&mut tx, merchant_refund_no).await?)
    }

    async fn record_refund_submission(
        &self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::record_refund_submission(
            &mut tx,
            merchant_refund_no,
            provider_refund_no,
            outcome,
            now,
        )
        .await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }

    async fn converge_refund(
        &self,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlPaymentError::from)?;
        let out = SqlPaymentStore::converge_refund(&mut tx, snapshot, now).await?;
        tx.commit().await.map_err(SqlPaymentError::from)?;
        Ok(out)
    }
}
