//! Exhaustive `PaymentIntent` / `RefundIntent` state machine with hard cumulative refund
//! ceilings, `OutcomeUnknown` query-before-retry guards, and monotonic out-of-order notification
//! convergence (100% private fields).

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, EpochMs, RetryClass, SafeDiagnosticError,
    is_valid_visible_token as is_valid_token,
};
use uuid::Uuid;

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

#[derive(Deserialize)]
struct RawProviderChargePayload {
    merchant_trade_no: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: ProviderChargeStatus,
    occurred_at: EpochMs,
}

/// Channel-neutral charge payload returned by provider query or verified webhook decoding
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProviderChargePayload")]
pub struct ProviderChargePayload {
    merchant_trade_no: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: ProviderChargeStatus,
    occurred_at: EpochMs,
}

impl TryFrom<RawProviderChargePayload> for ProviderChargePayload {
    type Error = PaymentError;

    fn try_from(raw: RawProviderChargePayload) -> Result<Self, Self::Error> {
        Self::new(
            raw.merchant_trade_no,
            raw.provider_trade_no,
            raw.currency,
            raw.amount,
            raw.status,
            raw.occurred_at,
        )
    }
}

impl ProviderChargePayload {
    pub fn new(
        merchant_trade_no: impl Into<String>,
        provider_trade_no: Option<String>,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        status: ProviderChargeStatus,
        occurred_at: EpochMs,
    ) -> Result<Self, PaymentError> {
        let merchant_trade_no = merchant_trade_no.into();
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        if let Some(ref trade_no) = provider_trade_no {
            validate_id(trade_no, "provider_trade_no")?;
        }
        if amount.is_zero() {
            return Err(PaymentError::ZeroAmount);
        }
        Ok(Self {
            merchant_trade_no,
            provider_trade_no,
            currency,
            amount,
            status,
            occurred_at,
        })
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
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
    pub const fn status(&self) -> ProviderChargeStatus {
        self.status
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

#[derive(Deserialize)]
struct RawProviderRefundPayload {
    merchant_refund_no: String,
    merchant_trade_no: String,
    provider_refund_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: ProviderRefundStatus,
    occurred_at: EpochMs,
}

/// Channel-neutral refund payload returned by provider query or verified webhook decoding
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProviderRefundPayload")]
pub struct ProviderRefundPayload {
    merchant_refund_no: String,
    merchant_trade_no: String,
    provider_refund_no: Option<String>,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    status: ProviderRefundStatus,
    occurred_at: EpochMs,
}

impl TryFrom<RawProviderRefundPayload> for ProviderRefundPayload {
    type Error = PaymentError;

    fn try_from(raw: RawProviderRefundPayload) -> Result<Self, Self::Error> {
        Self::new(
            raw.merchant_refund_no,
            raw.merchant_trade_no,
            raw.provider_refund_no,
            raw.currency,
            raw.amount,
            raw.status,
            raw.occurred_at,
        )
    }
}

impl ProviderRefundPayload {
    pub fn new(
        merchant_refund_no: impl Into<String>,
        merchant_trade_no: impl Into<String>,
        provider_refund_no: Option<String>,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        status: ProviderRefundStatus,
        occurred_at: EpochMs,
    ) -> Result<Self, PaymentError> {
        let merchant_refund_no = merchant_refund_no.into();
        let merchant_trade_no = merchant_trade_no.into();
        validate_id(&merchant_refund_no, "merchant_refund_no")?;
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        if let Some(ref refund_no) = provider_refund_no {
            validate_id(refund_no, "provider_refund_no")?;
        }
        if amount.is_zero() {
            return Err(PaymentError::ZeroAmount);
        }
        Ok(Self {
            merchant_refund_no,
            merchant_trade_no,
            provider_refund_no,
            currency,
            amount,
            status,
            occurred_at,
        })
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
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
    pub const fn status(&self) -> ProviderRefundStatus {
        self.status
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Decoded inbound provider webhook payload dispatched to single-transaction convergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderWebhookPayload {
    Charge(ProviderChargePayload),
    Refund(ProviderRefundPayload),
}

/// Atomic deduplication result for an inbound provider webhook event ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderEventReceipt {
    FirstSeen,
    Duplicate,
}

/// Optimistic concurrency (CAS `version`) conflict error classified as [`RetryClass::Transient`]
/// so callers cleanly distinguish retryable contention from permanent `400` validation errors
/// like [`PaymentError::RefundExceedsCaptured`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("optimistic concurrency conflict on {entity} `{id}` (expected version {expected_version})")]
pub struct PaymentConflictError {
    entity: &'static str,
    id: Uuid,
    expected_version: u64,
}

impl PaymentConflictError {
    #[must_use]
    pub const fn new(entity: &'static str, id: Uuid, expected_version: u64) -> Self {
        Self {
            entity,
            id,
            expected_version,
        }
    }

    #[must_use]
    pub const fn entity(&self) -> &'static str {
        self.entity
    }

    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub const fn expected_version(&self) -> u64 {
        self.expected_version
    }
}

impl SafeDiagnosticError for PaymentConflictError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        }
    }
}

impl From<PaymentConflictError> for ApplicationError {
    fn from(err: PaymentConflictError) -> Self {
        Self::conflict("PAYMENT_VERSION_CONFLICT", err.to_string())
    }
}

/// Pure validation and state-transition errors for payment and refund intents.
#[derive(Debug, thiserror::Error)]
pub enum PaymentError {
    #[error("invalid payment identifier `{field}`")]
    InvalidIdentifier { field: &'static str },
    #[error("payment or refund amount must be strictly positive")]
    ZeroAmount,
    #[error("payment intent `{intent_ref}` not found")]
    PaymentNotFound { intent_ref: String },
    #[error("refund intent `{refund_ref}` not found")]
    RefundNotFound { refund_ref: String },
    #[error("merchant trade number `{merchant_trade_no}` already exists with conflicting payload")]
    DuplicateMerchantTradeNo { merchant_trade_no: String },
    #[error(
        "merchant refund number `{merchant_refund_no}` already exists with conflicting payload"
    )]
    DuplicateMerchantRefundNo { merchant_refund_no: String },
    #[error("payment `{intent_id}` cannot be refunded while in status `{status}`")]
    PaymentNotRefundable {
        intent_id: Uuid,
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
    ProviderPayloadMismatch { field: &'static str },
    #[error(
        "duplicate webhook event `({provider}, {provider_event_id})` has mismatched payload hash"
    )]
    WebhookPayloadHashMismatch {
        provider: String,
        provider_event_id: String,
    },
    #[error("conflicting terminal provider state: local `{local}` vs provider `{provider}`")]
    ConflictingTerminalState {
        local: &'static str,
        provider: &'static str,
    },
    #[error("corrupt payment persistence state: {0}")]
    Corrupt(#[from] DataIntegrityError),
}

impl From<PaymentError> for ApplicationError {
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
            | PaymentError::ProviderPayloadMismatch { .. }
            | PaymentError::WebhookPayloadHashMismatch { .. }
            | PaymentError::ConflictingTerminalState { .. } => {
                Self::conflict("PAYMENT_CONFLICT", err.to_string())
            }
            PaymentError::Corrupt(fact) => Self::corrupt_fact(fact),
        }
    }
}

#[derive(Deserialize)]
struct RawPaymentIntent {
    intent_id: Uuid,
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

/// Persisted payment intent with compile-time enforced refund headroom and capture invariants
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPaymentIntent")]
pub struct PaymentIntent {
    intent_id: Uuid,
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
        intent_id: Uuid,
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
        if validate_id(&merchant_trade_no, "merchant_trade_no").is_err()
            || validate_id(&provider, "provider").is_err()
        {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "merchant_trade_no",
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
        if updated_at < created_at {
            return Err(DataIntegrityError::new(
                PAYMENT_INTENTS_TABLE,
                "updated_at",
                "payment intent updated_at precedes created_at",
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
    pub const fn intent_id(&self) -> Uuid {
        self.intent_id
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
    refund_id: Uuid,
    payment_intent_id: Uuid,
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

/// Persisted refund intent linked to a [`PaymentIntent`] with compile-time enforced invariants
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRefundIntent")]
pub struct RefundIntent {
    refund_id: Uuid,
    payment_intent_id: Uuid,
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
        refund_id: Uuid,
        payment_intent_id: Uuid,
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
        if validate_id(&merchant_trade_no, "merchant_trade_no").is_err()
            || validate_id(&merchant_refund_no, "merchant_refund_no").is_err()
            || validate_id(&provider, "provider").is_err()
        {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "merchant_refund_no",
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
        if updated_at < created_at {
            return Err(DataIntegrityError::new(
                REFUND_INTENTS_TABLE,
                "updated_at",
                "refund intent updated_at precedes created_at",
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
    pub const fn refund_id(&self) -> Uuid {
        self.refund_id
    }

    #[must_use]
    pub const fn payment_intent_id(&self) -> Uuid {
        self.payment_intent_id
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
    ConvergenceEffect, PaymentDomainEvent, PaymentTransition, RefundTransition,
    ReserveRefundTransition, converge_payment, converge_refund, plan_create_payment,
    plan_create_refund, record_charge_outcome, record_refund_outcome,
};

pub(crate) fn validate_id(raw: &str, field: &'static str) -> Result<(), PaymentError> {
    if raw.is_empty() || raw.len() > MAX_ID_LEN || !is_valid_token(raw) {
        return Err(PaymentError::InvalidIdentifier { field });
    }
    Ok(())
}

#[cfg(feature = "postgres")]
pub(crate) fn validate_sha256_hex(raw: &str, field: &'static str) -> Result<(), PaymentError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PaymentError::InvalidIdentifier { field });
    }
    Ok(())
}
