//! Pure payment and refund convergence state-machine transitions (`*Transition`, 100% private
//! fields, monotonic `updated_at`, and `provider_refund_no` preservation on `OutcomeUnknown`).

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use uuid::Uuid;

use super::{
    PAYMENT_INTENTS_TABLE, PaymentError, PaymentIntent, PaymentStatus, ProviderChargePayload,
    ProviderChargeStatus, ProviderRefundPayload, ProviderRefundStatus, REFUND_INTENTS_TABLE,
    RefundIntent, RefundStatus, validate_id,
};

/// Whether a notification/outcome mutated local state or was a monotonic idempotent no-op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConvergenceEffect {
    Transitioned,
    NoOp,
}

/// Structured domain event emitted on state transitions for caller-owned transactional outbox
/// publishing (`SK-AR-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum PaymentDomainEvent {
    PaymentAwaitingAction {
        intent_id: Uuid,
        merchant_trade_no: String,
        provider_trade_no: Option<String>,
    },
    PaymentOutcomeUnknown {
        intent_id: Uuid,
        merchant_trade_no: String,
    },
    PaymentSucceeded {
        intent_id: Uuid,
        merchant_trade_no: String,
        provider_trade_no: Option<String>,
        currency: CurrencyCode,
        captured_minor: i64,
    },
    PaymentFailed {
        intent_id: Uuid,
        merchant_trade_no: String,
    },
    PaymentClosed {
        intent_id: Uuid,
        merchant_trade_no: String,
    },
    RefundProcessing {
        refund_id: Uuid,
        payment_intent_id: Uuid,
        merchant_refund_no: String,
        provider_refund_no: Option<String>,
    },
    RefundOutcomeUnknown {
        refund_id: Uuid,
        payment_intent_id: Uuid,
        merchant_refund_no: String,
        provider_refund_no: Option<String>,
    },
    RefundSucceeded {
        refund_id: Uuid,
        payment_intent_id: Uuid,
        merchant_refund_no: String,
        provider_refund_no: Option<String>,
        currency: CurrencyCode,
        amount_minor: i64,
    },
    RefundFailed {
        refund_id: Uuid,
        payment_intent_id: Uuid,
        merchant_refund_no: String,
    },
    RefundClosed {
        refund_id: Uuid,
        payment_intent_id: Uuid,
        merchant_refund_no: String,
    },
}

/// Pure transition produced by converging or recording an outcome on a [`PaymentIntent`]
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentTransition {
    next: PaymentIntent,
    effect: ConvergenceEffect,
    event: Option<PaymentDomainEvent>,
}

impl PaymentTransition {
    #[must_use]
    pub const fn next(&self) -> &PaymentIntent {
        &self.next
    }

    #[must_use]
    pub const fn effect(&self) -> ConvergenceEffect {
        self.effect
    }

    #[must_use]
    pub const fn event(&self) -> Option<&PaymentDomainEvent> {
        self.event.as_ref()
    }

    #[must_use]
    pub fn into_parts(self) -> (PaymentIntent, ConvergenceEffect, Option<PaymentDomainEvent>) {
        (self.next, self.effect, self.event)
    }
}

/// Pure transition produced by [`plan_create_refund`] reserving refund headroom on a
/// [`PaymentIntent`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveRefundTransition {
    next_payment: PaymentIntent,
    refund: RefundIntent,
}

impl ReserveRefundTransition {
    #[must_use]
    pub const fn next_payment(&self) -> &PaymentIntent {
        &self.next_payment
    }

    #[must_use]
    pub const fn refund(&self) -> &RefundIntent {
        &self.refund
    }

    #[must_use]
    pub fn into_parts(self) -> (PaymentIntent, RefundIntent) {
        (self.next_payment, self.refund)
    }
}

/// Pure transition produced by converging or recording an outcome on a [`RefundIntent`] together
/// with its parent [`PaymentIntent`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefundTransition {
    next_payment: PaymentIntent,
    next_refund: RefundIntent,
    effect: ConvergenceEffect,
    event: Option<PaymentDomainEvent>,
}

impl RefundTransition {
    #[must_use]
    pub const fn next_payment(&self) -> &PaymentIntent {
        &self.next_payment
    }

    #[must_use]
    pub const fn next_refund(&self) -> &RefundIntent {
        &self.next_refund
    }

    #[must_use]
    pub const fn effect(&self) -> ConvergenceEffect {
        self.effect
    }

    #[must_use]
    pub const fn event(&self) -> Option<&PaymentDomainEvent> {
        self.event.as_ref()
    }

    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        PaymentIntent,
        RefundIntent,
        ConvergenceEffect,
        Option<PaymentDomainEvent>,
    ) {
        (self.next_payment, self.next_refund, self.effect, self.event)
    }
}

/// Plans creation of a new [`PaymentIntent`] in [`PaymentStatus::PendingSubmission`] (Tx1).
pub fn plan_create_payment(
    intent_id: Uuid,
    merchant_trade_no: impl Into<String>,
    provider: impl Into<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    now: EpochMs,
) -> Result<PaymentIntent, PaymentError> {
    let merchant_trade_no = merchant_trade_no.into();
    let provider = provider.into();
    validate_id(&merchant_trade_no, "merchant_trade_no")?;
    validate_id(&provider, "provider")?;
    if amount.is_zero() {
        return Err(PaymentError::ZeroAmount);
    }
    Ok(PaymentIntent {
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no: None,
        currency,
        amount,
        captured_minor: 0,
        refunded_minor: 0,
        pending_refund_minor: 0,
        status: PaymentStatus::PendingSubmission,
        version: 1,
        created_at: now,
        updated_at: now,
    })
}

/// Records the Tx2 outcome of the lock-free `create_charge` RPC:
/// - `unknown_outcome = true` transitions `PendingSubmission` -> `OutcomeUnknown` (preserving
///   `provider_trade_no` if supplied).
/// - `unknown_outcome = false` transitions `PendingSubmission` -> `AwaitingAction` (or keeps a
///   more advanced state if an out-of-order webhook already converged it).
pub fn record_charge_outcome(
    intent: &PaymentIntent,
    provider_trade_no: Option<String>,
    unknown_outcome: bool,
    now: EpochMs,
) -> Result<PaymentTransition, PaymentError> {
    if let Some(ref trade_no) = provider_trade_no {
        validate_id(trade_no, "provider_trade_no")?;
        if let Some(ref existing) = intent.provider_trade_no
            && existing != trade_no
        {
            return Err(PaymentError::ProviderPayloadMismatch {
                field: "provider_trade_no",
            });
        }
    }

    let mut next = intent.clone();
    match intent.status {
        PaymentStatus::PendingSubmission => {
            if next.provider_trade_no.is_none()
                && let Some(trade_no) = provider_trade_no
            {
                next.provider_trade_no = Some(trade_no);
            }
            next.version = next.version.saturating_add(1);
            next.updated_at = intent.updated_at.max(now);
            if unknown_outcome {
                next.status = PaymentStatus::OutcomeUnknown;
                let event = PaymentDomainEvent::PaymentOutcomeUnknown {
                    intent_id: next.intent_id,
                    merchant_trade_no: next.merchant_trade_no.clone(),
                };
                Ok(PaymentTransition {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: Some(event),
                })
            } else {
                next.status = PaymentStatus::AwaitingAction;
                let event = PaymentDomainEvent::PaymentAwaitingAction {
                    intent_id: next.intent_id,
                    merchant_trade_no: next.merchant_trade_no.clone(),
                    provider_trade_no: next.provider_trade_no.clone(),
                };
                Ok(PaymentTransition {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: Some(event),
                })
            }
        }
        PaymentStatus::AwaitingAction
        | PaymentStatus::OutcomeUnknown
        | PaymentStatus::Succeeded
        | PaymentStatus::Failed
        | PaymentStatus::Closed => {
            if next.provider_trade_no.is_none()
                && let Some(trade_no) = provider_trade_no
            {
                next.provider_trade_no = Some(trade_no);
                next.version = next.version.saturating_add(1);
                next.updated_at = intent.updated_at.max(now);
                return Ok(PaymentTransition {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::NoOp,
                event: None,
            })
        }
    }
}

/// Monotonically converges a [`PaymentIntent`] against an authoritative [`ProviderChargePayload`]
/// from either an inbound webhook or an active `query_charge` call.
pub fn converge_payment(
    intent: &PaymentIntent,
    payload: &ProviderChargePayload,
    now: EpochMs,
) -> Result<PaymentTransition, PaymentError> {
    if payload.merchant_trade_no() != intent.merchant_trade_no {
        return Err(PaymentError::ProviderPayloadMismatch {
            field: "merchant_trade_no",
        });
    }
    if payload.currency() != intent.currency {
        return Err(PaymentError::ProviderPayloadMismatch { field: "currency" });
    }
    if payload.amount() != intent.amount {
        return Err(PaymentError::ProviderPayloadMismatch { field: "amount" });
    }
    if let (Some(local_no), Some(snap_no)) = (
        intent.provider_trade_no.as_deref(),
        payload.provider_trade_no(),
    ) && local_no != snap_no
    {
        return Err(PaymentError::ProviderPayloadMismatch {
            field: "provider_trade_no",
        });
    }

    let mut next = intent.clone();
    let trade_no_updated =
        next.provider_trade_no.is_none() && payload.provider_trade_no().is_some();
    if let Some(snap_no) = payload.provider_trade_no() {
        validate_id(snap_no, "provider_trade_no")?;
        if next.provider_trade_no.is_none() {
            next.provider_trade_no = Some(snap_no.to_owned());
        }
    }

    match (intent.status, payload.status()) {
        (
            PaymentStatus::AwaitingAction
            | PaymentStatus::Succeeded
            | PaymentStatus::Failed
            | PaymentStatus::Closed,
            ProviderChargeStatus::Pending,
        )
        | (PaymentStatus::Succeeded, ProviderChargeStatus::Succeeded)
        | (PaymentStatus::Failed, ProviderChargeStatus::Failed)
        | (PaymentStatus::Closed, ProviderChargeStatus::Closed) => {
            if trade_no_updated {
                next.version = next.version.saturating_add(1);
                next.updated_at = intent.updated_at.max(now);
                return Ok(PaymentTransition {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::NoOp,
                event: None,
            })
        }
        (
            local @ (PaymentStatus::Succeeded | PaymentStatus::Failed | PaymentStatus::Closed),
            provider @ (ProviderChargeStatus::Succeeded
            | ProviderChargeStatus::Failed
            | ProviderChargeStatus::Closed),
        ) => Err(PaymentError::ConflictingTerminalState {
            local: local.as_str(),
            provider: provider.as_str(),
        }),
        (
            PaymentStatus::PendingSubmission | PaymentStatus::OutcomeUnknown,
            ProviderChargeStatus::Pending,
        ) => {
            next.status = PaymentStatus::AwaitingAction;
            next.version = next.version.saturating_add(1);
            next.updated_at = intent.updated_at.max(now);
            let event = PaymentDomainEvent::PaymentAwaitingAction {
                intent_id: next.intent_id,
                merchant_trade_no: next.merchant_trade_no.clone(),
                provider_trade_no: next.provider_trade_no.clone(),
            };
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        (
            PaymentStatus::PendingSubmission
            | PaymentStatus::AwaitingAction
            | PaymentStatus::OutcomeUnknown,
            ProviderChargeStatus::Succeeded,
        ) => {
            next.status = PaymentStatus::Succeeded;
            next.captured_minor = next.amount.as_i64();
            next.version = next.version.saturating_add(1);
            next.updated_at = intent.updated_at.max(now);
            let event = PaymentDomainEvent::PaymentSucceeded {
                intent_id: next.intent_id,
                merchant_trade_no: next.merchant_trade_no.clone(),
                provider_trade_no: next.provider_trade_no.clone(),
                currency: next.currency,
                captured_minor: next.captured_minor,
            };
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        (
            PaymentStatus::PendingSubmission
            | PaymentStatus::AwaitingAction
            | PaymentStatus::OutcomeUnknown,
            ProviderChargeStatus::Failed,
        ) => {
            next.status = PaymentStatus::Failed;
            next.version = next.version.saturating_add(1);
            next.updated_at = intent.updated_at.max(now);
            let event = PaymentDomainEvent::PaymentFailed {
                intent_id: next.intent_id,
                merchant_trade_no: next.merchant_trade_no.clone(),
            };
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        (
            PaymentStatus::PendingSubmission
            | PaymentStatus::AwaitingAction
            | PaymentStatus::OutcomeUnknown,
            ProviderChargeStatus::Closed,
        ) => {
            next.status = PaymentStatus::Closed;
            next.version = next.version.saturating_add(1);
            next.updated_at = intent.updated_at.max(now);
            let event = PaymentDomainEvent::PaymentClosed {
                intent_id: next.intent_id,
                merchant_trade_no: next.merchant_trade_no.clone(),
            };
            Ok(PaymentTransition {
                next,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
    }
}

/// Reserves refund headroom on a `Succeeded` [`PaymentIntent`] (Tx1) enforcing
/// `refunded_minor + pending_refund_minor + amount <= captured_minor`.
pub fn plan_create_refund(
    payment: &PaymentIntent,
    refund_id: Uuid,
    merchant_refund_no: impl Into<String>,
    amount: NonNegativeMinorAmount,
    now: EpochMs,
) -> Result<ReserveRefundTransition, PaymentError> {
    if payment.status != PaymentStatus::Succeeded {
        return Err(PaymentError::PaymentNotRefundable {
            intent_id: payment.intent_id,
            status: payment.status.as_str(),
        });
    }
    let available = payment.refundable_minor();
    let merchant_refund_no = merchant_refund_no.into();
    validate_id(&merchant_refund_no, "merchant_refund_no")?;
    if amount.is_zero() {
        return Err(PaymentError::ZeroAmount);
    }
    if amount.as_i64() > available {
        return Err(PaymentError::RefundExceedsCaptured {
            requested_minor: amount.as_i64(),
            available_minor: available,
        });
    }

    let mut next_payment = payment.clone();
    next_payment.pending_refund_minor = next_payment
        .pending_refund_minor
        .checked_add(amount.as_i64())
        .ok_or_else(|| {
            DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "pending_refund_minor",
                "pending_refund_minor overflow",
            )
        })?;
    next_payment.version = next_payment.version.saturating_add(1);
    next_payment.updated_at = payment.updated_at.max(now);

    let refund = RefundIntent {
        refund_id,
        payment_intent_id: payment.intent_id,
        merchant_trade_no: payment.merchant_trade_no.clone(),
        merchant_refund_no,
        provider: payment.provider.clone(),
        provider_refund_no: None,
        currency: payment.currency,
        amount,
        status: RefundStatus::PendingSubmission,
        version: 1,
        created_at: now,
        updated_at: now,
    };
    Ok(ReserveRefundTransition {
        next_payment,
        refund,
    })
}

/// Records the Tx2 outcome of the lock-free `create_refund` RPC (`OutcomeUnknown` vs
/// `ProviderRefundStatus`).
///
/// When `outcome` is `None` (`OutcomeUnknown`), any supplied `provider_refund_no` is validated
/// and preserved on the [`RefundIntent`] rather than dropped.
pub fn record_refund_outcome(
    payment: &PaymentIntent,
    refund: &RefundIntent,
    provider_refund_no: Option<String>,
    outcome: Option<ProviderRefundStatus>,
    now: EpochMs,
) -> Result<RefundTransition, PaymentError> {
    if refund.payment_intent_id != payment.intent_id {
        return Err(PaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "payment_intent_id",
            "refund does not belong to payment intent",
        )));
    }
    match outcome {
        None => {
            if let Some(ref refund_no) = provider_refund_no {
                validate_id(refund_no, "provider_refund_no")?;
                if let Some(ref existing) = refund.provider_refund_no
                    && existing != refund_no
                {
                    return Err(PaymentError::ProviderPayloadMismatch {
                        field: "provider_refund_no",
                    });
                }
            }
            let mut next_refund = refund.clone();
            let refund_no_added =
                next_refund.provider_refund_no.is_none() && provider_refund_no.is_some();
            if refund_no_added {
                next_refund.provider_refund_no = provider_refund_no;
            }
            if refund.status != RefundStatus::PendingSubmission {
                if refund_no_added {
                    next_refund.version = next_refund.version.saturating_add(1);
                    next_refund.updated_at = refund.updated_at.max(now);
                    return Ok(RefundTransition {
                        next_payment: payment.clone(),
                        next_refund,
                        effect: ConvergenceEffect::Transitioned,
                        event: None,
                    });
                }
                return Ok(RefundTransition {
                    next_payment: payment.clone(),
                    next_refund,
                    effect: ConvergenceEffect::NoOp,
                    event: None,
                });
            }
            next_refund.status = RefundStatus::OutcomeUnknown;
            next_refund.version = next_refund.version.saturating_add(1);
            next_refund.updated_at = refund.updated_at.max(now);
            let event = PaymentDomainEvent::RefundOutcomeUnknown {
                refund_id: next_refund.refund_id,
                payment_intent_id: next_refund.payment_intent_id,
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
                provider_refund_no: next_refund.provider_refund_no.clone(),
            };
            Ok(RefundTransition {
                next_payment: payment.clone(),
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        Some(status) => {
            let payload = ProviderRefundPayload::new(
                refund.merchant_refund_no.clone(),
                refund.merchant_trade_no.clone(),
                provider_refund_no,
                refund.currency,
                refund.amount,
                status,
                now,
            )?;
            converge_refund(payment, refund, &payload, now)
        }
    }
}

/// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`]'s
/// `pending_refund_minor` / `refunded_minor` balances.
pub fn converge_refund(
    payment: &PaymentIntent,
    refund: &RefundIntent,
    payload: &ProviderRefundPayload,
    now: EpochMs,
) -> Result<RefundTransition, PaymentError> {
    if refund.payment_intent_id != payment.intent_id {
        return Err(PaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "payment_intent_id",
            "refund does not belong to payment intent",
        )));
    }
    if payload.merchant_refund_no() != refund.merchant_refund_no {
        return Err(PaymentError::ProviderPayloadMismatch {
            field: "merchant_refund_no",
        });
    }
    if payload.merchant_trade_no() != refund.merchant_trade_no {
        return Err(PaymentError::ProviderPayloadMismatch {
            field: "merchant_trade_no",
        });
    }
    if payload.currency() != refund.currency {
        return Err(PaymentError::ProviderPayloadMismatch { field: "currency" });
    }
    if payload.amount() != refund.amount {
        return Err(PaymentError::ProviderPayloadMismatch { field: "amount" });
    }
    if let (Some(local_no), Some(snap_no)) = (
        refund.provider_refund_no.as_deref(),
        payload.provider_refund_no(),
    ) && local_no != snap_no
    {
        return Err(PaymentError::ProviderPayloadMismatch {
            field: "provider_refund_no",
        });
    }

    let mut next_payment = payment.clone();
    let mut next_refund = refund.clone();
    let ref_no_updated =
        next_refund.provider_refund_no.is_none() && payload.provider_refund_no().is_some();
    if let Some(snap_no) = payload.provider_refund_no() {
        validate_id(snap_no, "provider_refund_no")?;
        if next_refund.provider_refund_no.is_none() {
            next_refund.provider_refund_no = Some(snap_no.to_owned());
        }
    }

    match (refund.status, payload.status()) {
        (
            RefundStatus::Processing
            | RefundStatus::Succeeded
            | RefundStatus::Failed
            | RefundStatus::Closed,
            ProviderRefundStatus::Processing,
        )
        | (RefundStatus::Succeeded, ProviderRefundStatus::Succeeded)
        | (RefundStatus::Failed, ProviderRefundStatus::Failed)
        | (RefundStatus::Closed, ProviderRefundStatus::Closed) => {
            if ref_no_updated {
                next_refund.version = next_refund.version.saturating_add(1);
                next_refund.updated_at = refund.updated_at.max(now);
                return Ok(RefundTransition {
                    next_payment,
                    next_refund,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(RefundTransition {
                next_payment,
                next_refund,
                effect: ConvergenceEffect::NoOp,
                event: None,
            })
        }
        (
            local @ (RefundStatus::Succeeded | RefundStatus::Failed | RefundStatus::Closed),
            provider @ (ProviderRefundStatus::Succeeded
            | ProviderRefundStatus::Failed
            | ProviderRefundStatus::Closed),
        ) => Err(PaymentError::ConflictingTerminalState {
            local: local.as_str(),
            provider: provider.as_str(),
        }),
        (
            RefundStatus::PendingSubmission | RefundStatus::OutcomeUnknown,
            ProviderRefundStatus::Processing,
        ) => {
            next_refund.status = RefundStatus::Processing;
            next_refund.version = next_refund.version.saturating_add(1);
            next_refund.updated_at = refund.updated_at.max(now);
            let event = PaymentDomainEvent::RefundProcessing {
                refund_id: next_refund.refund_id,
                payment_intent_id: next_refund.payment_intent_id,
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
                provider_refund_no: next_refund.provider_refund_no.clone(),
            };
            Ok(RefundTransition {
                next_payment,
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        (
            RefundStatus::PendingSubmission
            | RefundStatus::Processing
            | RefundStatus::OutcomeUnknown,
            ProviderRefundStatus::Succeeded,
        ) => {
            let amt = refund.amount.as_i64();
            next_payment.pending_refund_minor = next_payment
                .pending_refund_minor
                .checked_sub(amt)
                .filter(|&v| v >= 0)
                .ok_or_else(|| {
                    DataIntegrityError::new(
                        PAYMENT_INTENTS_TABLE,
                        "pending_refund_minor",
                        "pending_refund_minor smaller than settling refund",
                    )
                })?;
            next_payment.refunded_minor = next_payment
                .refunded_minor
                .checked_add(amt)
                .filter(|&v| v <= next_payment.captured_minor)
                .ok_or_else(|| {
                    DataIntegrityError::new(
                        PAYMENT_INTENTS_TABLE,
                        "refunded_minor",
                        "refunded_minor exceeds captured_minor on settlement",
                    )
                })?;
            next_payment.version = next_payment.version.saturating_add(1);
            next_payment.updated_at = payment.updated_at.max(now);

            next_refund.status = RefundStatus::Succeeded;
            next_refund.version = next_refund.version.saturating_add(1);
            next_refund.updated_at = refund.updated_at.max(now);
            let event = PaymentDomainEvent::RefundSucceeded {
                refund_id: next_refund.refund_id,
                payment_intent_id: next_refund.payment_intent_id,
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
                provider_refund_no: next_refund.provider_refund_no.clone(),
                currency: next_refund.currency,
                amount_minor: amt,
            };
            Ok(RefundTransition {
                next_payment,
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        (
            RefundStatus::PendingSubmission
            | RefundStatus::Processing
            | RefundStatus::OutcomeUnknown,
            ProviderRefundStatus::Failed | ProviderRefundStatus::Closed,
        ) => {
            let amt = refund.amount.as_i64();
            next_payment.pending_refund_minor = next_payment
                .pending_refund_minor
                .checked_sub(amt)
                .filter(|&v| v >= 0)
                .ok_or_else(|| {
                    DataIntegrityError::new(
                        PAYMENT_INTENTS_TABLE,
                        "pending_refund_minor",
                        "pending_refund_minor smaller than failed/closed refund",
                    )
                })?;
            next_payment.version = next_payment.version.saturating_add(1);
            next_payment.updated_at = payment.updated_at.max(now);

            let is_failed = payload.status() == ProviderRefundStatus::Failed;
            next_refund.status = if is_failed {
                RefundStatus::Failed
            } else {
                RefundStatus::Closed
            };
            next_refund.version = next_refund.version.saturating_add(1);
            next_refund.updated_at = refund.updated_at.max(now);
            let event = if is_failed {
                PaymentDomainEvent::RefundFailed {
                    refund_id: next_refund.refund_id,
                    payment_intent_id: next_refund.payment_intent_id,
                    merchant_refund_no: next_refund.merchant_refund_no.clone(),
                }
            } else {
                PaymentDomainEvent::RefundClosed {
                    refund_id: next_refund.refund_id,
                    payment_intent_id: next_refund.payment_intent_id,
                    merchant_refund_no: next_refund.merchant_refund_no.clone(),
                }
            };
            Ok(RefundTransition {
                next_payment,
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn test_uuid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn record_refund_outcome_preserves_provider_refund_no_on_unknown_outcome()
    -> Result<(), Box<dyn std::error::Error>> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let amt = NonNegativeMinorAmount::new(1_000)?;
        let intent =
            plan_create_payment(test_uuid(1), "mtn-1", "demo-gw", CurrencyCode::CNY, amt, t0)?;
        let paid = converge_payment(
            &intent,
            &ProviderChargePayload::new(
                "mtn-1",
                Some("pgw-1".to_owned()),
                CurrencyCode::CNY,
                amt,
                ProviderChargeStatus::Succeeded,
                t0,
            )?,
            t0,
        )?;
        let reserved = plan_create_refund(
            paid.next(),
            test_uuid(2),
            "mrn-1",
            NonNegativeMinorAmount::new(400)?,
            t0,
        )?;
        let unk = record_refund_outcome(
            reserved.next_payment(),
            reserved.refund(),
            Some("prf-999".to_owned()),
            None,
            EpochMs::from_millis(t0.as_millis() + 500),
        )?;
        assert_eq!(unk.effect(), ConvergenceEffect::Transitioned);
        assert_eq!(unk.next_refund().status(), RefundStatus::OutcomeUnknown);
        assert_eq!(unk.next_refund().provider_refund_no(), Some("prf-999"));
        Ok(())
    }

    proptest! {
        #[test]
        fn payment_convergence_is_monotonic_and_never_leaves_terminal_state(
            statuses in prop::collection::vec(0u8..4, 1..12)
        ) {
            let t0 = EpochMs::from_millis(1_700_000_000_000);
            let amt_res = NonNegativeMinorAmount::new(5_000);
            prop_assert!(amt_res.is_ok());
            if let Ok(amt) = amt_res {
                let intent_res = plan_create_payment(
                    test_uuid(10),
                    "mtn-prop",
                    "demo-gw",
                    CurrencyCode::USD,
                    amt,
                    t0,
                );
                prop_assert!(intent_res.is_ok());
                if let Ok(mut current) = intent_res {
                    let mut terminal: Option<PaymentStatus> = None;
                    for (idx, code) in statuses.into_iter().enumerate() {
                        let prov_status = match code {
                            0 => ProviderChargeStatus::Pending,
                            1 => ProviderChargeStatus::Succeeded,
                            2 => ProviderChargeStatus::Failed,
                            _ => ProviderChargeStatus::Closed,
                        };
                        let now = EpochMs::from_millis(t0.as_millis() + i64::try_from(idx).unwrap_or(0) * 100);
                        let payload_res = ProviderChargePayload::new(
                            "mtn-prop",
                            Some("pgw-prop".to_owned()),
                            CurrencyCode::USD,
                            amt,
                            prov_status,
                            now,
                        );
                        prop_assert!(payload_res.is_ok());
                        if let Ok(payload) = payload_res {
                            let res = converge_payment(&current, &payload, now);
                            match (terminal, prov_status) {
                                (Some(term), ProviderChargeStatus::Pending) => {
                                    prop_assert!(res.is_ok());
                                    if let Ok(tr) = res {
                                        prop_assert_eq!(tr.next().status(), term);
                                        current = tr.next().clone();
                                    }
                                }
                                (Some(term), other) => {
                                    let same = matches!(
                                        (term, other),
                                        (PaymentStatus::Succeeded, ProviderChargeStatus::Succeeded)
                                            | (PaymentStatus::Failed, ProviderChargeStatus::Failed)
                                            | (PaymentStatus::Closed, ProviderChargeStatus::Closed)
                                    );
                                    if same {
                                        prop_assert!(res.is_ok());
                                        if let Ok(tr) = res {
                                            prop_assert_eq!(tr.next().status(), term);
                                            current = tr.next().clone();
                                        }
                                    } else {
                                        let is_conflict = matches!(
                                            res,
                                            Err(PaymentError::ConflictingTerminalState { .. })
                                        );
                                        prop_assert!(is_conflict);
                                    }
                                }
                                (None, _) => {
                                    prop_assert!(res.is_ok());
                                    if let Ok(tr) = res {
                                        prop_assert!(tr.next().updated_at() >= current.updated_at());
                                        current = tr.next().clone();
                                        if current.status().is_terminal() {
                                            terminal = Some(current.status());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn refund_sequence_never_exceeds_captured_amount(
            captured in 100i64..100_000,
            ops in prop::collection::vec((1i64..50_000, 0u8..3), 1..15)
        ) {
            let t0 = EpochMs::from_millis(1_700_000_000_000);
            let amt_res = NonNegativeMinorAmount::new(captured);
            prop_assert!(amt_res.is_ok());
            if let Ok(amt) = amt_res {
                let intent_res = plan_create_payment(
                    test_uuid(20),
                    "mtn-ref",
                    "demo-gw",
                    CurrencyCode::CNY,
                    amt,
                    t0,
                );
                prop_assert!(intent_res.is_ok());
                if let Ok(intent) = intent_res {
                    let payload_res = ProviderChargePayload::new(
                        "mtn-ref",
                        Some("pgw-ref".to_owned()),
                        CurrencyCode::CNY,
                        amt,
                        ProviderChargeStatus::Succeeded,
                        t0,
                    );
                    prop_assert!(payload_res.is_ok());
                    if let Ok(payload) = payload_res {
                        let paid_res = converge_payment(&intent, &payload, t0);
                        prop_assert!(paid_res.is_ok());
                        if let Ok(paid) = paid_res {
                            let mut payment = paid.next().clone();
                            for (idx, (req_amt, outcome_code)) in ops.into_iter().enumerate() {
                                let rf_amt_res = NonNegativeMinorAmount::new(req_amt);
                                prop_assert!(rf_amt_res.is_ok());
                                if let Ok(rf_amt) = rf_amt_res {
                                    let avail = payment.refundable_minor();
                                    let mrn = format!("mrn-{idx}");
                                    let reserved = plan_create_refund(
                                        &payment,
                                        test_uuid(100 + u128::try_from(idx).unwrap_or(0)),
                                        &mrn,
                                        rf_amt,
                                        t0,
                                    );
                                    if req_amt > avail {
                                        let is_over = matches!(
                                            reserved,
                                            Err(PaymentError::RefundExceedsCaptured { .. })
                                        );
                                        prop_assert!(is_over);
                                    } else {
                                        prop_assert!(reserved.is_ok());
                                        if let Ok(res_tr) = reserved {
                                            payment = res_tr.next_payment().clone();
                                            let refund = res_tr.refund().clone();
                                            prop_assert!(
                                                payment.refunded_minor() + payment.pending_refund_minor()
                                                    <= payment.captured_minor()
                                            );
                                            let target = match outcome_code {
                                                0 => Some(ProviderRefundStatus::Succeeded),
                                                1 => Some(ProviderRefundStatus::Failed),
                                                _ => None, // remains pending in OutcomeUnknown
                                            };
                                            let settled = record_refund_outcome(
                                                &payment,
                                                &refund,
                                                Some(format!("prf-{idx}")),
                                                target,
                                                t0,
                                            );
                                            prop_assert!(settled.is_ok());
                                            if let Ok(s_tr) = settled {
                                                payment = s_tr.next_payment().clone();
                                                prop_assert!(
                                                    payment.refunded_minor()
                                                        + payment.pending_refund_minor()
                                                        <= payment.captured_minor()
                                                );
                                                prop_assert!(payment.refundable_minor() >= 0);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
