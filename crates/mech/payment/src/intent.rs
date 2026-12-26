//! Exhaustive `PaymentIntent` / `RefundIntent` state machine with hard cumulative refund
//! ceilings, `OutcomeUnknown` query-before-retry guards, and monotonic out-of-order notification
//! convergence.

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs, is_valid_token};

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

/// Channel-neutral refund status reported by an external payment provider (callback or query).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRefundStatus {
    Processing,
    Succeeded,
    Failed,
    Closed,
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
    #[error("invalid state transition from `{from}`")]
    InvalidTransition { from: &'static str },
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
            | PaymentError::InvalidTransition { .. }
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
        // An out-of-order webhook or query may already have advanced the intent while Tx2 raced.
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
        // Stale pending notification arriving after a terminal or already-awaiting state: no-op.
        (
            PaymentStatus::AwaitingAction
            | PaymentStatus::Succeeded
            | PaymentStatus::Failed
            | PaymentStatus::Closed,
            ProviderChargeStatus::Pending,
        ) => {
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
        // Idempotent duplicate terminal notifications.
        (PaymentStatus::Succeeded, ProviderChargeStatus::Succeeded)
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
        // Conflicting terminal states fail closed for reconciliation/alerting.
        (PaymentStatus::Succeeded, ProviderChargeStatus::Failed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "succeeded",
                provider: "failed",
            })
        }
        (PaymentStatus::Succeeded, ProviderChargeStatus::Closed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "succeeded",
                provider: "closed",
            })
        }
        (PaymentStatus::Failed, ProviderChargeStatus::Succeeded) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "failed",
                provider: "succeeded",
            })
        }
        (PaymentStatus::Failed, ProviderChargeStatus::Closed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "failed",
                provider: "closed",
            })
        }
        (PaymentStatus::Closed, ProviderChargeStatus::Succeeded) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "closed",
                provider: "succeeded",
            })
        }
        (PaymentStatus::Closed, ProviderChargeStatus::Failed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "closed",
                provider: "failed",
            })
        }
        // Valid forward transitions from PendingSubmission / AwaitingAction / OutcomeUnknown.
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
        // Stale/duplicate no-ops.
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
        // Conflicting terminal states fail closed.
        (RefundStatus::Succeeded, ProviderRefundStatus::Failed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "succeeded",
                provider: "failed",
            })
        }
        (RefundStatus::Succeeded, ProviderRefundStatus::Closed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "succeeded",
                provider: "closed",
            })
        }
        (RefundStatus::Failed, ProviderRefundStatus::Succeeded) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "failed",
                provider: "succeeded",
            })
        }
        (RefundStatus::Failed, ProviderRefundStatus::Closed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "failed",
                provider: "closed",
            })
        }
        (RefundStatus::Closed, ProviderRefundStatus::Succeeded) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "closed",
                provider: "succeeded",
            })
        }
        (RefundStatus::Closed, ProviderRefundStatus::Failed) => {
            Err(PaymentError::ConflictingTerminalState {
                local: "closed",
                provider: "failed",
            })
        }
        // Forward non-terminal transition.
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
        // Terminal Succeeded: move amount from pending_refund_minor -> refunded_minor.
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
        // Terminal Failed/Closed: release pending_refund_minor headroom.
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
