//! Pool-backed SQLite [`PaymentStore`] adapter (`SqlitePaymentPoolStore`).

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ClassifyRetry as _, EpochMs, RetryClass};
use svrkit_sqlite::SqlitePool;

use crate::intent::{
    PaymentConvergence, PaymentIntent, ProviderChargeSnapshot, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence, RefundIntent,
};
use crate::port::{PaymentStore, PaymentStoreError};

use super::store::{SqlitePaymentError, SqlitePaymentStore};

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
