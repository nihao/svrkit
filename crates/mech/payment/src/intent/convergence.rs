//! Pure payment and refund convergence state-machine transitions.

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};

use super::{
    PAYMENT_INTENTS_TABLE, PaymentError, PaymentIntent, PaymentStatus, ProviderChargeSnapshot,
    ProviderChargeStatus, ProviderRefundSnapshot, ProviderRefundStatus, REFUND_INTENTS_TABLE,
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
        intent_id: String,
        merchant_trade_no: String,
        provider_trade_no: Option<String>,
    },
    PaymentOutcomeUnknown {
        intent_id: String,
        merchant_trade_no: String,
    },
    PaymentSucceeded {
        intent_id: String,
        merchant_trade_no: String,
        provider_trade_no: Option<String>,
        currency: CurrencyCode,
        captured_minor: i64,
    },
    PaymentFailed {
        intent_id: String,
        merchant_trade_no: String,
    },
    PaymentClosed {
        intent_id: String,
        merchant_trade_no: String,
    },
    RefundProcessing {
        refund_id: String,
        payment_intent_id: String,
        merchant_refund_no: String,
        provider_refund_no: Option<String>,
    },
    RefundOutcomeUnknown {
        refund_id: String,
        payment_intent_id: String,
        merchant_refund_no: String,
    },
    RefundSucceeded {
        refund_id: String,
        payment_intent_id: String,
        merchant_refund_no: String,
        provider_refund_no: Option<String>,
        currency: CurrencyCode,
        amount_minor: i64,
    },
    RefundFailed {
        refund_id: String,
        payment_intent_id: String,
        merchant_refund_no: String,
    },
    RefundClosed {
        refund_id: String,
        payment_intent_id: String,
        merchant_refund_no: String,
    },
}

/// Result of converging a [`PaymentIntent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentConvergence {
    pub next: PaymentIntent,
    pub effect: ConvergenceEffect,
    pub event: Option<PaymentDomainEvent>,
}

/// Result of converging a [`RefundIntent`] together with its parent [`PaymentIntent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefundConvergence {
    pub next_payment: PaymentIntent,
    pub next_refund: RefundIntent,
    pub effect: ConvergenceEffect,
    pub event: Option<PaymentDomainEvent>,
}

/// Plans creation of a new [`PaymentIntent`] in [`PaymentStatus::PendingSubmission`] (Tx1).
pub fn plan_create_payment(
    intent_id: impl Into<String>,
    merchant_trade_no: impl Into<String>,
    provider: impl Into<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    now: EpochMs,
) -> Result<PaymentIntent, PaymentError> {
    let intent_id = intent_id.into();
    let merchant_trade_no = merchant_trade_no.into();
    let provider = provider.into();
    validate_id(&intent_id, "intent_id")?;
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
/// - `unknown_outcome = true` transitions `PendingSubmission` -> `OutcomeUnknown`.
/// - `unknown_outcome = false` transitions `PendingSubmission` -> `AwaitingAction` (or keeps a
///   more advanced state if an out-of-order webhook already converged it!).
pub fn record_charge_outcome(
    intent: &PaymentIntent,
    provider_trade_no: Option<String>,
    unknown_outcome: bool,
    now: EpochMs,
) -> Result<PaymentConvergence, PaymentError> {
    let mut next = intent.clone();
    match intent.status {
        PaymentStatus::PendingSubmission => {
            if let Some(ref trade_no) = provider_trade_no {
                validate_id(trade_no, "provider_trade_no")?;
                next.provider_trade_no = Some(trade_no.clone());
            }
            next.version += 1;
            next.updated_at = now;
            if unknown_outcome {
                next.status = PaymentStatus::OutcomeUnknown;
                let event = PaymentDomainEvent::PaymentOutcomeUnknown {
                    intent_id: next.intent_id.clone(),
                    merchant_trade_no: next.merchant_trade_no.clone(),
                };
                Ok(PaymentConvergence {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: Some(event),
                })
            } else {
                next.status = PaymentStatus::AwaitingAction;
                let event = PaymentDomainEvent::PaymentAwaitingAction {
                    intent_id: next.intent_id.clone(),
                    merchant_trade_no: next.merchant_trade_no.clone(),
                    provider_trade_no: next.provider_trade_no.clone(),
                };
                Ok(PaymentConvergence {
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
                && let Some(ref trade_no) = provider_trade_no
            {
                validate_id(trade_no, "provider_trade_no")?;
                next.provider_trade_no = Some(trade_no.clone());
                next.version += 1;
                next.updated_at = now;
                return Ok(PaymentConvergence {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(PaymentConvergence {
                next,
                effect: ConvergenceEffect::NoOp,
                event: None,
            })
        }
    }
}

/// Monotonically converges a [`PaymentIntent`] against an authoritative [`ProviderChargeSnapshot`]
/// from either an inbound webhook or an active `query_charge` call.
pub fn converge_payment(
    intent: &PaymentIntent,
    snapshot: &ProviderChargeSnapshot,
    now: EpochMs,
) -> Result<PaymentConvergence, PaymentError> {
    if snapshot.merchant_trade_no != intent.merchant_trade_no {
        return Err(PaymentError::ProviderSnapshotMismatch {
            field: "merchant_trade_no",
        });
    }
    if snapshot.currency != intent.currency {
        return Err(PaymentError::ProviderSnapshotMismatch { field: "currency" });
    }
    if snapshot.amount != intent.amount {
        return Err(PaymentError::ProviderSnapshotMismatch { field: "amount" });
    }
    if let (Some(local_no), Some(snap_no)) =
        (&intent.provider_trade_no, &snapshot.provider_trade_no)
        && local_no != snap_no
    {
        return Err(PaymentError::ProviderSnapshotMismatch {
            field: "provider_trade_no",
        });
    }

    let mut next = intent.clone();
    let trade_no_updated = next.provider_trade_no.is_none() && snapshot.provider_trade_no.is_some();
    if let Some(ref snap_no) = snapshot.provider_trade_no {
        validate_id(snap_no, "provider_trade_no")?;
        if next.provider_trade_no.is_none() {
            next.provider_trade_no = Some(snap_no.clone());
        }
    }

    match (intent.status, snapshot.status) {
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
                next.version += 1;
                next.updated_at = now;
                return Ok(PaymentConvergence {
                    next,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(PaymentConvergence {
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
            next.version += 1;
            next.updated_at = now;
            let event = PaymentDomainEvent::PaymentAwaitingAction {
                intent_id: next.intent_id.clone(),
                merchant_trade_no: next.merchant_trade_no.clone(),
                provider_trade_no: next.provider_trade_no.clone(),
            };
            Ok(PaymentConvergence {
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
            next.version += 1;
            next.updated_at = now;
            let event = PaymentDomainEvent::PaymentSucceeded {
                intent_id: next.intent_id.clone(),
                merchant_trade_no: next.merchant_trade_no.clone(),
                provider_trade_no: next.provider_trade_no.clone(),
                currency: next.currency,
                captured_minor: next.captured_minor,
            };
            Ok(PaymentConvergence {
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
            next.version += 1;
            next.updated_at = now;
            let event = PaymentDomainEvent::PaymentFailed {
                intent_id: next.intent_id.clone(),
                merchant_trade_no: next.merchant_trade_no.clone(),
            };
            Ok(PaymentConvergence {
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
            next.version += 1;
            next.updated_at = now;
            let event = PaymentDomainEvent::PaymentClosed {
                intent_id: next.intent_id.clone(),
                merchant_trade_no: next.merchant_trade_no.clone(),
            };
            Ok(PaymentConvergence {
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
    refund_id: impl Into<String>,
    merchant_refund_no: impl Into<String>,
    amount: NonNegativeMinorAmount,
    now: EpochMs,
) -> Result<(PaymentIntent, RefundIntent), PaymentError> {
    if payment.status != PaymentStatus::Succeeded {
        return Err(PaymentError::PaymentNotRefundable {
            intent_id: payment.intent_id.clone(),
            status: payment.status.as_str(),
        });
    }
    let available = payment.refundable_minor();
    let refund_id = refund_id.into();
    let merchant_refund_no = merchant_refund_no.into();
    validate_id(&refund_id, "refund_id")?;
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
    next_payment.version += 1;
    next_payment.updated_at = now;

    let refund = RefundIntent {
        refund_id,
        payment_intent_id: payment.intent_id.clone(),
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
    Ok((next_payment, refund))
}

/// Records the Tx2 outcome of the lock-free `create_refund` RPC (`OutcomeUnknown` vs
/// `ProviderRefundStatus`).
pub fn record_refund_outcome(
    payment: &PaymentIntent,
    refund: &RefundIntent,
    provider_refund_no: Option<String>,
    outcome: Option<ProviderRefundStatus>,
    now: EpochMs,
) -> Result<RefundConvergence, PaymentError> {
    if refund.payment_intent_id != payment.intent_id {
        return Err(PaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "payment_intent_id",
            "refund does not belong to payment intent",
        )));
    }
    match outcome {
        None => {
            if refund.status != RefundStatus::PendingSubmission {
                return Ok(RefundConvergence {
                    next_payment: payment.clone(),
                    next_refund: refund.clone(),
                    effect: ConvergenceEffect::NoOp,
                    event: None,
                });
            }
            let mut next_refund = refund.clone();
            next_refund.status = RefundStatus::OutcomeUnknown;
            next_refund.version += 1;
            next_refund.updated_at = now;
            let event = PaymentDomainEvent::RefundOutcomeUnknown {
                refund_id: next_refund.refund_id.clone(),
                payment_intent_id: next_refund.payment_intent_id.clone(),
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
            };
            Ok(RefundConvergence {
                next_payment: payment.clone(),
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
        Some(status) => {
            let snap = ProviderRefundSnapshot {
                merchant_refund_no: refund.merchant_refund_no.clone(),
                merchant_trade_no: refund.merchant_trade_no.clone(),
                provider_refund_no,
                currency: refund.currency,
                amount: refund.amount,
                status,
                occurred_at: now,
            };
            converge_refund(payment, refund, &snap, now)
        }
    }
}

/// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`]'s
/// `pending_refund_minor` / `refunded_minor` balances.
pub fn converge_refund(
    payment: &PaymentIntent,
    refund: &RefundIntent,
    snapshot: &ProviderRefundSnapshot,
    now: EpochMs,
) -> Result<RefundConvergence, PaymentError> {
    if refund.payment_intent_id != payment.intent_id {
        return Err(PaymentError::Corrupt(DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "payment_intent_id",
            "refund does not belong to payment intent",
        )));
    }
    if snapshot.merchant_refund_no != refund.merchant_refund_no {
        return Err(PaymentError::ProviderSnapshotMismatch {
            field: "merchant_refund_no",
        });
    }
    if snapshot.merchant_trade_no != refund.merchant_trade_no {
        return Err(PaymentError::ProviderSnapshotMismatch {
            field: "merchant_trade_no",
        });
    }
    if snapshot.currency != refund.currency {
        return Err(PaymentError::ProviderSnapshotMismatch { field: "currency" });
    }
    if snapshot.amount != refund.amount {
        return Err(PaymentError::ProviderSnapshotMismatch { field: "amount" });
    }
    if let (Some(local_no), Some(snap_no)) =
        (&refund.provider_refund_no, &snapshot.provider_refund_no)
        && local_no != snap_no
    {
        return Err(PaymentError::ProviderSnapshotMismatch {
            field: "provider_refund_no",
        });
    }

    let mut next_payment = payment.clone();
    let mut next_refund = refund.clone();
    let ref_no_updated =
        next_refund.provider_refund_no.is_none() && snapshot.provider_refund_no.is_some();
    if let Some(ref snap_no) = snapshot.provider_refund_no {
        validate_id(snap_no, "provider_refund_no")?;
        if next_refund.provider_refund_no.is_none() {
            next_refund.provider_refund_no = Some(snap_no.clone());
        }
    }

    match (refund.status, snapshot.status) {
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
                next_refund.version += 1;
                next_refund.updated_at = now;
                return Ok(RefundConvergence {
                    next_payment,
                    next_refund,
                    effect: ConvergenceEffect::Transitioned,
                    event: None,
                });
            }
            Ok(RefundConvergence {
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
            next_refund.version += 1;
            next_refund.updated_at = now;
            let event = PaymentDomainEvent::RefundProcessing {
                refund_id: next_refund.refund_id.clone(),
                payment_intent_id: next_refund.payment_intent_id.clone(),
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
                provider_refund_no: next_refund.provider_refund_no.clone(),
            };
            Ok(RefundConvergence {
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
            next_payment.version += 1;
            next_payment.updated_at = now;

            next_refund.status = RefundStatus::Succeeded;
            next_refund.version += 1;
            next_refund.updated_at = now;
            let event = PaymentDomainEvent::RefundSucceeded {
                refund_id: next_refund.refund_id.clone(),
                payment_intent_id: next_refund.payment_intent_id.clone(),
                merchant_refund_no: next_refund.merchant_refund_no.clone(),
                provider_refund_no: next_refund.provider_refund_no.clone(),
                currency: next_refund.currency,
                amount_minor: amt,
            };
            Ok(RefundConvergence {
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
            next_payment.version += 1;
            next_payment.updated_at = now;

            let is_failed = snapshot.status == ProviderRefundStatus::Failed;
            next_refund.status = if is_failed {
                RefundStatus::Failed
            } else {
                RefundStatus::Closed
            };
            next_refund.version += 1;
            next_refund.updated_at = now;
            let event = if is_failed {
                PaymentDomainEvent::RefundFailed {
                    refund_id: next_refund.refund_id.clone(),
                    payment_intent_id: next_refund.payment_intent_id.clone(),
                    merchant_refund_no: next_refund.merchant_refund_no.clone(),
                }
            } else {
                PaymentDomainEvent::RefundClosed {
                    refund_id: next_refund.refund_id.clone(),
                    payment_intent_id: next_refund.payment_intent_id.clone(),
                    merchant_refund_no: next_refund.merchant_refund_no.clone(),
                }
            };
            Ok(RefundConvergence {
                next_payment,
                next_refund,
                effect: ConvergenceEffect::Transitioned,
                event: Some(event),
            })
        }
    }
}
