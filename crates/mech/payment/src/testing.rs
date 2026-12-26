//! In-memory reference [`PaymentStore`] and shared backend-agnostic contract suite.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use svrkit_core::EpochMs;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};

use crate::intent::{
    ConvergenceEffect, PaymentConvergence, PaymentError, PaymentIntent, ProviderChargeSnapshot,
    ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence,
    RefundIntent, converge_payment, converge_refund, plan_create_payment, plan_create_refund,
    record_charge_outcome, record_refund_outcome,
};
use crate::port::{PaymentStore, PaymentStoreError};

#[derive(Debug, Default)]
struct MemoryPaymentState {
    payments: BTreeMap<String, PaymentIntent>,
    payments_by_trade_no: BTreeMap<String, String>,
    refunds: BTreeMap<String, RefundIntent>,
    provider_events: BTreeSet<(String, String)>,
}

/// Thread-safe in-memory reference implementation of [`PaymentStore`].
#[derive(Debug, Default)]
pub struct MemoryPaymentStore {
    state: Mutex<MemoryPaymentState>,
}

impl MemoryPaymentStore {
    /// Creates an empty [`MemoryPaymentStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryPaymentState>, PaymentStoreError> {
        self.state
            .lock()
            .map_err(|_| PaymentStoreError::internal("in-memory payment store mutex poisoned"))
    }
}

impl PaymentStore for MemoryPaymentStore {
    async fn create_payment_intent(
        &self,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<PaymentIntent, PaymentStoreError> {
        let planned = plan_create_payment(
            intent_id,
            merchant_trade_no,
            provider,
            currency,
            amount,
            now,
        )?;
        let mut guard = self.lock()?;
        if let Some(existing_id) = guard.payments_by_trade_no.get(merchant_trade_no) {
            let existing = guard
                .payments
                .get(existing_id)
                .cloned()
                .ok_or_else(|| PaymentStoreError::internal("missing existing payment"))?;
            if existing.provider() == provider
                && existing.currency() == currency
                && existing.amount() == amount
            {
                return Ok(existing);
            }
            return Err(PaymentStoreError::Payment(
                PaymentError::DuplicateMerchantTradeNo {
                    merchant_trade_no: merchant_trade_no.to_owned(),
                },
            ));
        }
        guard.payments_by_trade_no.insert(
            planned.merchant_trade_no().to_owned(),
            planned.intent_id().to_owned(),
        );
        guard
            .payments
            .insert(planned.intent_id().to_owned(), planned.clone());
        Ok(planned)
    }

    async fn load_payment(
        &self,
        intent_id: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let guard = self.lock()?;
        Ok(guard.payments.get(intent_id).cloned())
    }

    async fn load_payment_by_trade_no(
        &self,
        merchant_trade_no: &str,
    ) -> Result<Option<PaymentIntent>, PaymentStoreError> {
        let guard = self.lock()?;
        let Some(id) = guard.payments_by_trade_no.get(merchant_trade_no) else {
            return Ok(None);
        };
        Ok(guard.payments.get(id).cloned())
    }

    async fn record_charge_submission(
        &self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut guard = self.lock()?;
        let id = guard
            .payments_by_trade_no
            .get(merchant_trade_no)
            .cloned()
            .ok_or_else(|| {
                PaymentStoreError::Payment(PaymentError::PaymentNotFound {
                    intent_id: merchant_trade_no.to_owned(),
                })
            })?;
        let current = guard
            .payments
            .get(&id)
            .cloned()
            .ok_or_else(|| PaymentStoreError::internal("missing payment"))?;
        let conv = record_charge_outcome(&current, provider_trade_no, unknown_outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            guard.payments.insert(id, conv.next.clone());
        }
        Ok(conv)
    }

    async fn record_provider_event_once(
        &self,
        provider: &str,
        provider_event_id: &str,
        _payload_sha256: &str,
        _now: EpochMs,
    ) -> Result<ProviderEventReceipt, PaymentStoreError> {
        let mut guard = self.lock()?;
        if guard
            .provider_events
            .insert((provider.to_owned(), provider_event_id.to_owned()))
        {
            Ok(ProviderEventReceipt::FirstSeen)
        } else {
            Ok(ProviderEventReceipt::Duplicate)
        }
    }

    async fn converge_payment(
        &self,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> Result<PaymentConvergence, PaymentStoreError> {
        let mut guard = self.lock()?;
        let id = guard
            .payments_by_trade_no
            .get(&snapshot.merchant_trade_no)
            .cloned()
            .ok_or_else(|| {
                PaymentStoreError::Payment(PaymentError::PaymentNotFound {
                    intent_id: snapshot.merchant_trade_no.clone(),
                })
            })?;
        let current = guard
            .payments
            .get(&id)
            .cloned()
            .ok_or_else(|| PaymentStoreError::internal("missing payment"))?;
        let conv = converge_payment(&current, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            guard.payments.insert(id, conv.next.clone());
        }
        Ok(conv)
    }

    async fn reserve_refund_intent(
        &self,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> Result<(PaymentIntent, RefundIntent), PaymentStoreError> {
        let mut guard = self.lock()?;
        if let Some(existing) = guard.refunds.get(merchant_refund_no).cloned() {
            if existing.payment_intent_id() == payment_intent_id && existing.amount() == amount {
                let payment = guard
                    .payments
                    .get(payment_intent_id)
                    .cloned()
                    .ok_or_else(|| PaymentStoreError::internal("parent payment missing"))?;
                return Ok((payment, existing));
            }
            return Err(PaymentStoreError::Payment(
                PaymentError::DuplicateMerchantRefundNo {
                    merchant_refund_no: merchant_refund_no.to_owned(),
                },
            ));
        }
        let payment = guard
            .payments
            .get(payment_intent_id)
            .cloned()
            .ok_or_else(|| {
                PaymentStoreError::Payment(PaymentError::PaymentNotFound {
                    intent_id: payment_intent_id.to_owned(),
                })
            })?;
        let (next_payment, refund) =
            plan_create_refund(&payment, refund_id, merchant_refund_no, amount, now)?;
        guard
            .payments
            .insert(next_payment.intent_id().to_owned(), next_payment.clone());
        guard
            .refunds
            .insert(refund.merchant_refund_no().to_owned(), refund.clone());
        Ok((next_payment, refund))
    }

    async fn load_refund_by_no(
        &self,
        merchant_refund_no: &str,
    ) -> Result<Option<RefundIntent>, PaymentStoreError> {
        let guard = self.lock()?;
        Ok(guard.refunds.get(merchant_refund_no).cloned())
    }

    async fn record_refund_submission(
        &self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut guard = self.lock()?;
        let refund = guard
            .refunds
            .get(merchant_refund_no)
            .cloned()
            .ok_or_else(|| {
                PaymentStoreError::Payment(PaymentError::RefundNotFound {
                    refund_id: merchant_refund_no.to_owned(),
                })
            })?;
        let payment = guard
            .payments
            .get(refund.payment_intent_id())
            .cloned()
            .ok_or_else(|| PaymentStoreError::internal("parent payment missing"))?;
        let conv = record_refund_outcome(&payment, &refund, provider_refund_no, outcome, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            guard.payments.insert(
                conv.next_payment.intent_id().to_owned(),
                conv.next_payment.clone(),
            );
            guard.refunds.insert(
                conv.next_refund.merchant_refund_no().to_owned(),
                conv.next_refund.clone(),
            );
        }
        Ok(conv)
    }

    async fn converge_refund(
        &self,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> Result<RefundConvergence, PaymentStoreError> {
        let mut guard = self.lock()?;
        let refund = guard
            .refunds
            .get(&snapshot.merchant_refund_no)
            .cloned()
            .ok_or_else(|| {
                PaymentStoreError::Payment(PaymentError::RefundNotFound {
                    refund_id: snapshot.merchant_refund_no.clone(),
                })
            })?;
        let payment = guard
            .payments
            .get(refund.payment_intent_id())
            .cloned()
            .ok_or_else(|| PaymentStoreError::internal("parent payment missing"))?;
        let conv = converge_refund(&payment, &refund, snapshot, now)?;
        if conv.effect == ConvergenceEffect::Transitioned {
            guard.payments.insert(
                conv.next_payment.intent_id().to_owned(),
                conv.next_payment.clone(),
            );
            guard.refunds.insert(
                conv.next_refund.merchant_refund_no().to_owned(),
                conv.next_refund.clone(),
            );
        }
        Ok(conv)
    }
}

/// Shared contract suite executed against memory, SQLite, and PostgreSQL [`PaymentStore`]
/// implementations.
pub mod contract {
    use core::fmt;

    use svrkit_core::EpochMs;
    use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};

    use crate::intent::{
        ConvergenceEffect, PaymentError, PaymentStatus, ProviderChargeSnapshot,
        ProviderChargeStatus, ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus,
        RefundStatus,
    };
    use crate::port::{PaymentStore, PaymentStoreError};

    fn check(cond: bool, msg: impl Into<String>) -> Result<(), String> {
        if cond { Ok(()) } else { Err(msg.into()) }
    }

    fn check_eq<T: PartialEq + fmt::Debug>(a: &T, b: &T, ctx: &str) -> Result<(), String> {
        if a == b {
            Ok(())
        } else {
            Err(format!("{ctx}: expected {b:?}, got {a:?}"))
        }
    }

    /// Runs the shared payment & refund persistence contract (idempotent create, event dedup,
    /// monotonic convergence, refund headroom enforcement, and over-refund rejection).
    pub async fn run_payment_contract<S: PaymentStore>(store: &S) -> Result<(), String> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let amt_1000 = NonNegativeMinorAmount::new(1_000).map_err(|e| e.to_string())?;
        let amt_600 = NonNegativeMinorAmount::new(600).map_err(|e| e.to_string())?;

        let created = store
            .create_payment_intent(
                "pi-contract-1",
                "mtn-contract-1",
                "gw",
                CurrencyCode::CNY,
                amt_1000,
                t0,
            )
            .await
            .map_err(|e| format!("create_payment_intent failed: {e}"))?;
        check_eq(
            &created.status(),
            &PaymentStatus::PendingSubmission,
            "initial status",
        )?;

        let first_evt = store
            .record_provider_event_once("gw", "evt-contract-1", "sha-1", t0)
            .await
            .map_err(|e| format!("record_provider_event_once failed: {e}"))?;
        check_eq(&first_evt, &ProviderEventReceipt::FirstSeen, "first event")?;
        let dup_evt = store
            .record_provider_event_once("gw", "evt-contract-1", "sha-1", t0)
            .await
            .map_err(|e| format!("dup event failed: {e}"))?;
        check_eq(&dup_evt, &ProviderEventReceipt::Duplicate, "dup event")?;

        let conv = store
            .converge_payment(
                &ProviderChargeSnapshot {
                    merchant_trade_no: "mtn-contract-1".to_owned(),
                    provider_trade_no: Some("pgw-contract-1".to_owned()),
                    currency: CurrencyCode::CNY,
                    amount: amt_1000,
                    status: ProviderChargeStatus::Succeeded,
                    occurred_at: t0.saturating_add(1_000),
                },
                t0.saturating_add(1_000),
            )
            .await
            .map_err(|e| format!("converge_payment failed: {e}"))?;
        check_eq(
            &conv.effect,
            &ConvergenceEffect::Transitioned,
            "converge payment",
        )?;
        check_eq(
            &conv.next.status(),
            &PaymentStatus::Succeeded,
            "succeeded status",
        )?;

        let (p_res, r_res) = store
            .reserve_refund_intent(
                "pi-contract-1",
                "rf-contract-1",
                "mrn-contract-1",
                amt_600,
                t0.saturating_add(2_000),
            )
            .await
            .map_err(|e| format!("reserve_refund_intent failed: {e}"))?;
        check_eq(
            &p_res.pending_refund_minor(),
            &600,
            "pending refund reserved",
        )?;
        check_eq(
            &r_res.status(),
            &RefundStatus::PendingSubmission,
            "refund pending",
        )?;

        let over = store
            .reserve_refund_intent(
                "pi-contract-1",
                "rf-contract-2",
                "mrn-contract-2",
                amt_600,
                t0.saturating_add(3_000),
            )
            .await;
        check(
            matches!(
                over,
                Err(PaymentStoreError::Payment(
                    PaymentError::RefundExceedsCaptured { .. }
                ))
            ),
            format!("over-refund must fail with RefundExceedsCaptured, got {over:?}"),
        )?;

        let r_conv = store
            .converge_refund(
                &ProviderRefundSnapshot {
                    merchant_refund_no: "mrn-contract-1".to_owned(),
                    merchant_trade_no: "mtn-contract-1".to_owned(),
                    provider_refund_no: Some("prw-1".to_owned()),
                    currency: CurrencyCode::CNY,
                    amount: amt_600,
                    status: ProviderRefundStatus::Succeeded,
                    occurred_at: t0.saturating_add(4_000),
                },
                t0.saturating_add(4_000),
            )
            .await
            .map_err(|e| format!("converge_refund failed: {e}"))?;
        check_eq(
            &r_conv.next_refund.status(),
            &RefundStatus::Succeeded,
            "refund succeeded",
        )?;
        check_eq(
            &r_conv.next_payment.refunded_minor(),
            &600,
            "payment refunded minor",
        )?;
        check_eq(
            &r_conv.next_payment.pending_refund_minor(),
            &0,
            "payment pending cleared",
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::{MemoryPaymentStore, contract};

    fn block_on_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn memory_payment_store_passes_shared_contract() {
        let store = MemoryPaymentStore::new();
        block_on_ready(contract::run_payment_contract(&store))
            .expect("memory payment store must pass shared contract");
    }
}
