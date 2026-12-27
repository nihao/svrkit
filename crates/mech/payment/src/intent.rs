//! Exhaustive `PaymentIntent` / `RefundIntent` state machine with hard cumulative refund
//! ceilings, `OutcomeUnknown` query-before-retry guards, and monotonic out-of-order notification
//! convergence.

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs, is_valid_visible_token as is_valid_token};

/// Canonical SQL table name for payment intents.
pub const PAYMENT_INTENTS_TABLE: &str = "payment_intents";

/// Canonical SQL table name for refund intents.
pub const REFUND_INTENTS_TABLE: &str = "refund_intents";

/// Canonical SQL table name for deduplicated provider webhook events.
pub const PAYMENT_PROVIDER_EVENTS_TABLE: &str = "payment_provider_events";

/// Exhaustive lifecycle status of a [`PaymentIntent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// Persisted in Tx1 with an immutable `merchant_trade_no` prior to lock-free gateway RPC.
    PendingSubmission,
    /// Provider acknowledged charge creation; awaiting customer payment or callback.
    AwaitingAction,
    /// Outbound `create_charge` timed out or disconnected; must query by `merchant_trade_no`
    /// rather than issuing a new trade number.
    OutcomeUnknown,
    /// Terminal: payment succeeded and full `amount` is captured.
    Succeeded,
    /// Terminal: payment permanently failed.
    Failed,
    /// Terminal: payment expired or was closed without capture.
    Closed,
}

impl PaymentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingSubmission => "pending_submission",
            Self::AwaitingAction => "awaiting_action",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Closed => "closed",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending_submission" => Some(Self::PendingSubmission),
            "awaiting_action" => Some(Self::AwaitingAction),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Closed)
    }
}

/// Exhaustive lifecycle status of a [`RefundIntent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefundStatus {
    /// Reserved in Tx1 (`pending_refund_minor` incremented) prior to lock-free gateway RPC.
    PendingSubmission,
    /// Provider accepted refund and is settling funds.
    Processing,
    /// Outbound `create_refund` timed out or disconnected; must query by `merchant_refund_no`.
    OutcomeUnknown,
    /// Terminal: refund succeeded (`pending_refund_minor` moved to `refunded_minor`).
    Succeeded,
    /// Terminal: refund permanently failed (`pending_refund_minor` released).
    Failed,
    /// Terminal: refund closed without payout (`pending_refund_minor` released).
    Closed,
}

impl RefundStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingSubmission => "pending_submission",
            Self::Processing => "processing",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Closed => "closed",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending_submission" => Some(Self::PendingSubmission),
            "processing" => Some(Self::Processing),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Closed)
    }
}

/// Channel-neutral charge status reported by an external payment provider (callback or query).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderChargeStatus {
    Pending,
    Succeeded,
    Failed,
    Closed,
}

impl ProviderChargeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Closed => "closed",
        }
    }
}

/// Channel-neutral refund status reported by an external payment provider (callback or query).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRefundStatus {
    Processing,
    Succeeded,
    Failed,
    Closed,
}

impl ProviderRefundStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Processing => "processing",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Closed => "closed",
        }
    }
}

/// Channel-neutral charge snapshot returned by provider query or verified webhook decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderChargeSnapshot {
    pub merchant_trade_no: String,
    pub provider_trade_no: Option<String>,
    pub currency: CurrencyCode,
    pub amount: NonNegativeMinorAmount,
    pub status: ProviderChargeStatus,
    pub occurred_at: EpochMs,
}

/// Channel-neutral refund snapshot returned by provider query or verified webhook decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRefundSnapshot {
    pub merchant_refund_no: String,
    pub merchant_trade_no: String,
    pub provider_refund_no: Option<String>,
    pub currency: CurrencyCode,
    pub amount: NonNegativeMinorAmount,
    pub status: ProviderRefundStatus,
    pub occurred_at: EpochMs,
}

/// Atomic deduplication result for an inbound provider webhook event ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderEventReceipt {
    FirstSeen,
    Duplicate,
}

/// Pure validation and state-transition errors for payment and refund intents.
#[derive(Debug, thiserror::Error)]
pub enum PaymentError {
    #[error("invalid payment identifier `{field}`")]
    InvalidIdentifier { field: &'static str },
    #[error("payment or refund amount must be strictly positive")]
    ZeroAmount,
    #[error("payment intent `{intent_id}` not found")]
    PaymentNotFound { intent_id: String },
    #[error("refund intent `{refund_id}` not found")]
    RefundNotFound { refund_id: String },
    #[error("merchant trade number `{merchant_trade_no}` already exists with conflicting payload")]
    DuplicateMerchantTradeNo { merchant_trade_no: String },
    #[error(
        "merchant refund number `{merchant_refund_no}` already exists with conflicting payload"
    )]
    DuplicateMerchantRefundNo { merchant_refund_no: String },
    #[error("payment `{intent_id}` cannot be refunded while in status `{status}`")]
    PaymentNotRefundable {
        intent_id: String,
        status: &'static str,
    },
    #[error(
        "refund amount ({requested_minor}) exceeds remaining refundable balance ({available_minor})"
    )]
    RefundExceedsCaptured {
        requested_minor: i64,
        available_minor: i64,
    },
    #[error("provider notification mismatch on `{field}`")]
    ProviderSnapshotMismatch { field: &'static str },
    #[error("conflicting terminal provider state: local `{local}` vs provider `{provider}`")]
    ConflictingTerminalState {
        local: &'static str,
        provider: &'static str,
    },
    #[error("corrupt payment persistence state: {0}")]
    Corrupt(#[from] DataIntegrityError),
}

impl From<PaymentError> for svrkit_core::ApplicationError {
    fn from(err: PaymentError) -> Self {
        match err {
            PaymentError::InvalidIdentifier { .. }
            | PaymentError::ZeroAmount
            | PaymentError::RefundExceedsCaptured { .. } => {
                Self::bad_request("INVALID_PAYMENT_REQUEST", err.to_string())
            }
            PaymentError::PaymentNotFound { .. } | PaymentError::RefundNotFound { .. } => {
                Self::not_found("PAYMENT_NOT_FOUND", err.to_string())
            }
            PaymentError::DuplicateMerchantTradeNo { .. }
            | PaymentError::DuplicateMerchantRefundNo { .. }
            | PaymentError::PaymentNotRefundable { .. }
            | PaymentError::ProviderSnapshotMismatch { .. }
            | PaymentError::ConflictingTerminalState { .. } => {
                Self::conflict("PAYMENT_CONFLICT", err.to_string())
            }
            PaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
        }
    }
}

#[derive(Deserialize)]
struct RawPaymentIntent {
    intent_id: String,
    merchant_trade_no: String,
    provider: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    captured_minor: i64,
    refunded_minor: i64,
    pending_refund_minor: i64,
    status: PaymentStatus,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

/// Persisted payment intent with compile-time enforced refund headroom and capture invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPaymentIntent")]
pub struct PaymentIntent {
    intent_id: String,
    merchant_trade_no: String,
    provider: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    captured_minor: i64,
    refunded_minor: i64,
    pending_refund_minor: i64,
    status: PaymentStatus,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

impl TryFrom<RawPaymentIntent> for PaymentIntent {
    type Error = DataIntegrityError;

    fn try_from(raw: RawPaymentIntent) -> Result<Self, Self::Error> {
        Self::try_from_persisted(
            raw.intent_id,
            raw.merchant_trade_no,
            raw.provider,
            raw.provider_trade_no,
            raw.currency,
            raw.amount,
            raw.captured_minor,
            raw.refunded_minor,
            raw.pending_refund_minor,
            raw.status,
            raw.version,
            raw.created_at,
            raw.updated_at,
        )
    }
}

impl PaymentIntent {
    /// Checked hydration boundary verifying all structural, capture, and refund ceiling invariants.
    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 persisted row hydration matching payment_intents schema"
    )]
    pub fn try_from_persisted(
        intent_id: String,
        merchant_trade_no: String,
        provider: String,
        provider_trade_no: Option<String>,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        captured_minor: i64,
        refunded_minor: i64,
        pending_refund_minor: i64,
        status: PaymentStatus,
        version: u64,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if validate_id(&intent_id, "intent_id").is_err()
            || validate_id(&merchant_trade_no, "merchant_trade_no").is_err()
            || validate_id(&provider, "provider").is_err()
        {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "intent_id",
                "invalid persisted payment identifier",
            ));
        }
        if let Some(ref trade_no) = provider_trade_no
            && validate_id(trade_no, "provider_trade_no").is_err()
        {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "provider_trade_no",
                "invalid persisted provider_trade_no",
            ));
        }
        if version == 0 {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "version",
                "payment intent version must be >= 1",
            ));
        }
        let amt = amount.as_i64();
        if amt <= 0 {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "amount_minor",
                "payment amount must be strictly positive",
            ));
        }
        if captured_minor < 0
            || captured_minor > amt
            || refunded_minor < 0
            || pending_refund_minor < 0
        {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "captured_minor",
                "negative or out-of-bounds captured/refunded minor units",
            ));
        }
        let reserved_total = refunded_minor
            .checked_add(pending_refund_minor)
            .ok_or_else(|| {
                DataIntegrityError::new(
                    PAYMENT_INTENTS_TABLE,
                    "refunded_minor",
                    "refunded + pending_refund overflow",
                )
            })?;
        if reserved_total > captured_minor {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "refunded_minor",
                "cumulative refunded + pending_refund exceeds captured_minor",
            ));
        }
        if status == PaymentStatus::Succeeded && captured_minor != amt {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "captured_minor",
                "succeeded payment has captured_minor != amount_minor",
            ));
        }
        if status != PaymentStatus::Succeeded && captured_minor != 0 {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "captured_minor",
                "non-succeeded payment has non-zero captured_minor",
            ));
        }
        Ok(Self {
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
            created_at,
            updated_at,
        })
    }

    #[must_use]
    pub fn intent_id(&self) -> &str {
        &self.intent_id
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    #[must_use]
    pub fn provider_trade_no(&self) -> Option<&str> {
        self.provider_trade_no.as_deref()
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount(&self) -> NonNegativeMinorAmount {
        self.amount
    }

    #[must_use]
    pub const fn captured_minor(&self) -> i64 {
        self.captured_minor
    }

    #[must_use]
    pub const fn refunded_minor(&self) -> i64 {
        self.refunded_minor
    }

    #[must_use]
    pub const fn pending_refund_minor(&self) -> i64 {
        self.pending_refund_minor
    }

    #[must_use]
    pub const fn status(&self) -> PaymentStatus {
        self.status
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }

    /// Remaining amount that can safely be reserved for new refunds.
    #[must_use]
    pub const fn refundable_minor(&self) -> i64 {
        self.captured_minor - self.refunded_minor - self.pending_refund_minor
    }
}

#[derive(Deserialize)]
struct RawRefundIntent {
    refund_id: String,
    payment_intent_id: String,
    merchant_trade_no: String,
    merchant_refund_no: String,
    provider: String,
    provider_refund_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: RefundStatus,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

/// Persisted refund intent linked to a [`PaymentIntent`] with compile-time enforced invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRefundIntent")]
pub struct RefundIntent {
    refund_id: String,
    payment_intent_id: String,
    merchant_trade_no: String,
    merchant_refund_no: String,
    provider: String,
    provider_refund_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: RefundStatus,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

impl TryFrom<RawRefundIntent> for RefundIntent {
    type Error = DataIntegrityError;

    fn try_from(raw: RawRefundIntent) -> Result<Self, Self::Error> {
        Self::try_from_persisted(
            raw.refund_id,
            raw.payment_intent_id,
            raw.merchant_trade_no,
            raw.merchant_refund_no,
            raw.provider,
            raw.provider_refund_no,
            raw.currency,
            raw.amount,
            raw.status,
            raw.version,
            raw.created_at,
            raw.updated_at,
        )
    }
}

impl RefundIntent {
    /// Checked hydration boundary verifying all persisted refund intent invariants.
    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 persisted row hydration matching refund_intents schema"
    )]
    pub fn try_from_persisted(
        refund_id: String,
        payment_intent_id: String,
        merchant_trade_no: String,
        merchant_refund_no: String,
        provider: String,
        provider_refund_no: Option<String>,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        status: RefundStatus,
        version: u64,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if validate_id(&refund_id, "refund_id").is_err()
            || validate_id(&payment_intent_id, "payment_intent_id").is_err()
            || validate_id(&merchant_trade_no, "merchant_trade_no").is_err()
            || validate_id(&merchant_refund_no, "merchant_refund_no").is_err()
            || validate_id(&provider, "provider").is_err()
        {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "refund_id",
                "invalid persisted refund identifier",
            ));
        }
        if let Some(ref refund_no) = provider_refund_no
            && validate_id(refund_no, "provider_refund_no").is_err()
        {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "provider_refund_no",
                "invalid persisted provider_refund_no",
            ));
        }
        if version == 0 {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "version",
                "refund intent version must be >= 1",
            ));
        }
        if amount.as_i64() <= 0 {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "amount_minor",
                "refund amount must be strictly positive",
            ));
        }
        Ok(Self {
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
            created_at,
            updated_at,
        })
    }

    #[must_use]
    pub fn refund_id(&self) -> &str {
        &self.refund_id
    }

    #[must_use]
    pub fn payment_intent_id(&self) -> &str {
        &self.payment_intent_id
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    #[must_use]
    pub fn provider_refund_no(&self) -> Option<&str> {
        self.provider_refund_no.as_deref()
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount(&self) -> NonNegativeMinorAmount {
        self.amount
    }

    #[must_use]
    pub const fn status(&self) -> RefundStatus {
        self.status
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }
}

mod convergence;

pub use convergence::{
    ConvergenceEffect, PaymentConvergence, PaymentDomainEvent, RefundConvergence, converge_payment,
    converge_refund, plan_create_payment, plan_create_refund, record_charge_outcome,
    record_refund_outcome,
};

pub(crate) fn validate_id(raw: &str, field: &'static str) -> Result<(), PaymentError> {
    if raw.is_empty() || raw.len() > MAX_ID_LEN || !is_valid_token(raw) {
        return Err(PaymentError::InvalidIdentifier { field });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_and_refund_fsm_enforces_monotonicity_unknown_outcome_and_refund_ceiling() {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let amt = NonNegativeMinorAmount::new(1_000).expect("1000");
        let intent = plan_create_payment("pi-1", "mtn-1", "demo-gw", CurrencyCode::CNY, amt, t0)
            .expect("plan");

        // Network timeout on create_charge -> OutcomeUnknown.
        let unk = record_charge_outcome(
            &intent,
            None,
            true,
            EpochMs::from_millis(t0.as_millis() + 500),
        )
        .expect("unknown");
        assert_eq!(unk.next.status(), PaymentStatus::OutcomeUnknown);

        // Query / webhook converges directly to Succeeded.
        let succ_snap = ProviderChargeSnapshot {
            merchant_trade_no: "mtn-1".to_owned(),
            provider_trade_no: Some("pgw-100".to_owned()),
            currency: CurrencyCode::CNY,
            amount: amt,
            status: ProviderChargeStatus::Succeeded,
            occurred_at: EpochMs::from_millis(t0.as_millis() + 1_000),
        };
        let paid = converge_payment(
            &unk.next,
            &succ_snap,
            EpochMs::from_millis(t0.as_millis() + 1_000),
        )
        .expect("converge succeeded");
        assert_eq!(paid.effect, ConvergenceEffect::Transitioned);
        assert_eq!(paid.next.status(), PaymentStatus::Succeeded);
        assert_eq!(paid.next.captured_minor(), 1_000);

        // Out-of-order stale Pending notification is a safe NoOp.
        let stale_snap = ProviderChargeSnapshot {
            status: ProviderChargeStatus::Pending,
            ..succ_snap.clone()
        };
        let noop = converge_payment(
            &paid.next,
            &stale_snap,
            EpochMs::from_millis(t0.as_millis() + 2_000),
        )
        .expect("stale pending");
        assert_eq!(noop.effect, ConvergenceEffect::NoOp);
        assert_eq!(noop.next.status(), PaymentStatus::Succeeded);

        // Conflicting Failed after Succeeded fails closed.
        let conflict_snap = ProviderChargeSnapshot {
            status: ProviderChargeStatus::Failed,
            ..succ_snap
        };
        assert!(matches!(
            converge_payment(
                &paid.next,
                &conflict_snap,
                EpochMs::from_millis(t0.as_millis() + 2_000)
            ),
            Err(PaymentError::ConflictingTerminalState { .. })
        ));

        // Partial refunds enforce cumulative ceiling across pending + settled refunds.
        let (p_after_r1, r1) = plan_create_refund(
            &paid.next,
            "rf-1",
            "mrn-1",
            NonNegativeMinorAmount::new(600).expect("600"),
            EpochMs::from_millis(t0.as_millis() + 3_000),
        )
        .expect("r1");
        assert_eq!(p_after_r1.pending_refund_minor(), 600);
        assert_eq!(p_after_r1.refundable_minor(), 400);

        // Requesting 401 while 600 is pending is rejected!
        assert!(matches!(
            plan_create_refund(
                &p_after_r1,
                "rf-over",
                "mrn-over",
                NonNegativeMinorAmount::new(401).expect("401"),
                EpochMs::from_millis(t0.as_millis() + 3_100),
            ),
            Err(PaymentError::RefundExceedsCaptured {
                requested_minor: 401,
                available_minor: 400,
            })
        ));

        // Settling r1 moves 600 from pending -> refunded.
        let r1_done = converge_refund(
            &p_after_r1,
            &r1,
            &ProviderRefundSnapshot {
                merchant_refund_no: "mrn-1".to_owned(),
                merchant_trade_no: "mtn-1".to_owned(),
                provider_refund_no: Some("pr-1".to_owned()),
                currency: CurrencyCode::CNY,
                amount: r1.amount(),
                status: ProviderRefundStatus::Succeeded,
                occurred_at: EpochMs::from_millis(t0.as_millis() + 4_000),
            },
            EpochMs::from_millis(t0.as_millis() + 4_000),
        )
        .expect("r1 done");
        assert_eq!(r1_done.next_payment.pending_refund_minor(), 0);
        assert_eq!(r1_done.next_payment.refunded_minor(), 600);
        assert_eq!(r1_done.next_refund.status(), RefundStatus::Succeeded);
    }

    #[test]
    fn serde_deserialization_rejects_corrupt_payment_and_refund_invariants() {
        let corrupt_payment = serde_json::json!({
            "intent_id": "pi-bad",
            "merchant_trade_no": "mtn-bad",
            "provider": "gw",
            "provider_trade_no": null,
            "currency": "CNY",
            "amount": 1000,
            "captured_minor": 1000,
            "refunded_minor": 600,
            "pending_refund_minor": 500,
            "status": "succeeded",
            "version": 2,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_000_i64
        });
        assert!(serde_json::from_value::<PaymentIntent>(corrupt_payment).is_err());

        let corrupt_refund = serde_json::json!({
            "refund_id": "rf-bad",
            "payment_intent_id": "pi-1",
            "merchant_trade_no": "mtn-1",
            "merchant_refund_no": "mrn-bad",
            "provider": "gw",
            "provider_refund_no": null,
            "currency": "CNY",
            "amount": 0,
            "status": "pending_submission",
            "version": 1,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_000_i64
        });
        assert!(serde_json::from_value::<RefundIntent>(corrupt_refund).is_err());
    }
}
